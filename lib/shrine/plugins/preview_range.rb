# frozen_string_literal: true

require "rack"
require "json"
require "securerandom"
require "time"

class Shrine
  module Plugins
    # The `preview_range` plugin adds an auditable, authorization-bound file
    # reading entry point for *previews* (for example a support agent reading
    # only the opening explanation of an attachment).
    #
    # Unlike the `download_endpoint` plugin, whose byte range comes from the
    # client-supplied `Range` header and whose full download is authorized by
    # its own (optional) signature, every preview response is constrained by a
    # {Shrine::PreviewGrant}: an approval record that is bound to one local
    # {Shrine::UploadedFile} and one inclusive byte interval. The endpoint
    # resolves and validates the exact interval that will be returned before
    # the Rack body is handed to the server; the {Shrine::PreviewRangeBody}
    # then enforces that interval while streaming fixed-size read blocks, so
    # block boundaries that do not line up with the approved interval can never
    # cause extra bytes to be emitted.
    #
    # Every authorization decision, block read, chunk yield and stream close is
    # recorded by a {Shrine::PreviewAuditLog}, making the range restriction
    # auditable. Full downloads continue to go through the existing
    # `download_endpoint` authorization (for example its signed URLs); this
    # plugin does not weaken that path.
    #
    #     Shrine.plugin :preview_range, chunk_size: 16
    #
    #     grants = Shrine::PreviewGrantRegistry.new
    #     grant  = grants.issue(uploaded_file, start_offset: 0, end_offset: 127,
    #                           ticket: "TICKET-42", granted_by: "approval-service")
    #
    #     endpoint = uploader_class.preview_range_endpoint(
    #       authorizer: ->(request) { grants.find(request.params["grant"]) }
    #     )
    #     run endpoint
    module PreviewRange
      # Default streaming block size. Small enough to keep memory usage flat;
      # acceptance scenarios may pass a smaller value to exercise blocks that
      # cross the approved interval.
      DEFAULT_CHUNK_SIZE = 16 * 1024

      def self.configure(uploader, options = {})
        uploader.opts[:preview_range] ||= {
          chunk_size:     DEFAULT_CHUNK_SIZE,
          disposition:     "inline",
          cache_control:  "private, no-store",
          content_type:   nil,
        }
        uploader.opts[:preview_range].merge!(options)
      end

      module ClassMethods
        # Returns the Rack application that serves grant-bound preview ranges.
        # Per-call `options` override the plugin's configured defaults.
        def preview_range_endpoint(**options)
          Shrine::PreviewRangeEndpoint.new(
            shrine_class: self,
            **opts[:preview_range].merge(options),
          )
        end
      end
    end

    register_plugin(:preview_range, PreviewRange)
  end

  # A validated, inclusive byte interval `[begin, end]` that a preview grant
  # is allowed to return. Instances are frozen and carry the exact
  # `Content-Length` the body will deliver.
  class PreviewByteRange
    class InvalidRange < Shrine::Error; end

    attr_reader :begin_offset, :end_offset

    def initialize(begin_offset, end_offset)
      @begin_offset = Integer(begin_offset)
      @end_offset   = Integer(end_offset)
      validate!
      freeze
    end

    # Resolves the approved interval against the actual file size and returns
    # the concrete interval the request will return. Raises
    # {InvalidRange} when the approval is malformed or no longer fits the file.
    def self.resolve(range, file_size:)
      begin_offset, end_offset =
        if range.is_a?(Range)
          [range.begin, range.end]
        else
          begin_offset = range[:begin] || range[:start] || range["begin"] || range["start"]
          end_offset   = range[:end_offset] || range[:end] || range[:finish] ||
                         range["end_offset"] || range["end"] || range["finish"]
          [begin_offset, end_offset]
        end

      new(begin_offset, end_offset).tap do |interval|
        size = Integer(file_size)
        if interval.end_offset >= size
          raise InvalidRange,
                "approved range #{interval.begin_offset}..#{interval.end_offset} " \
                "exceeds file size #{size}"
        end
      end
    end

    def length
      end_offset - begin_offset + 1
    end
    alias size length

    def to_range
      begin_offset..end_offset
    end

    def include?(offset)
      begin_offset <= offset && offset <= end_offset
    end

    def to_h
      { begin: begin_offset, end: end_offset, length: length }
    end

    def inspect
      "#<Shrine::PreviewByteRange bytes=#{begin_offset}..#{end_offset} length=#{length}>"
    end

    private

    def validate!
      raise InvalidRange, "range begin must be non-negative, got #{begin_offset}" if begin_offset.negative?
      raise InvalidRange, "range end #{end_offset} is before begin #{begin_offset}" if end_offset < begin_offset
    end
  end

  # The auditable preview approval. It is bound to one Shrine uploaded file
  # (storage key + id, and the resolved local path for FileSystem storage) and
  # one byte interval. `token` is the opaque bearer credential presented by the
  # client; application-specific approval systems can build their own grant
  # objects and resolve them through a custom `authorizer` callable.
  class PreviewGrant
    attr_reader :id, :token, :file, :range, :ticket, :subject, :granted_by,
                :reason, :issued_at, :expires_at, :metadata

    def initialize(file:, start_offset:, end_offset:, id: nil, token: nil, ticket: nil,
                   subject: nil, granted_by: nil, reason: nil,
                   issued_at: nil, expires_at: nil, metadata: {})
      @file        = file
      @range       = PreviewByteRange.new(start_offset, end_offset).to_range
      @id          = id || SecureRandom.uuid
      @token       = token || SecureRandom.hex(24)
      @ticket      = ticket
      @subject     = subject
      @granted_by  = granted_by
      @reason      = reason
      @issued_at   = issued_at || Time.now.utc
      @expires_at  = expires_at
      @metadata    = metadata.dup
    end

    def start_offset
      range.begin
    end

    def end_offset
      range.end
    end

    def file_size
      file.size
    end

    def filename
      metadata[:filename] || file.original_filename || file.id.split("/").last
    end

    def content_type
      metadata[:content_type] || file.mime_type
    end

    # Absolute path of the local file when the backing storage is
    # {Shrine::Storage::FileSystem}; `nil` for remote storages.
    def local_path
      storage = file.storage
      if defined?(Storage::FileSystem) && storage.is_a?(Storage::FileSystem)
        storage.path(file.id).to_s
      end
    rescue Shrine::Error
      nil
    end

    # Stable identity of the bound local file, used in audit records so a
    # grant cannot be confused with another attachment.
    def file_identity
      {
        storage:     file.storage_key.to_s,
        id:          file.id,
        path:        local_path,
        size:        file_size,
        filename:    filename,
        content_type: content_type,
      }
    end

    def expired?(now = Time.now.utc)
      !expires_at.nil? && expires_at < now
    end

    def to_h
      {
        id:         id,
        token:      token,
        ticket:     ticket,
        subject:    subject,
        granted_by: granted_by,
        reason:     reason,
        issued_at:  issued_at.utc.iso8601(6),
        expires_at: expires_at&.utc&.iso8601(6),
        file:       file_identity,
        range:      { begin: start_offset, end: end_offset, length: end_offset - start_offset + 1 },
        metadata:   metadata,
      }
    end

    def inspect
      "#<Shrine::PreviewGrant id=#{id} file=#{file.storage_key}:#{file.id} " \
        "bytes=#{start_offset}..#{end_offset} ticket=#{ticket.inspect}>"
    end
  end

  # Thread-safe in-memory registry of issued preview grants. This is the
  # reference approval store used by tests and standalone acceptance scripts;
  # production applications normally resolve grants from their ticket/approval
  # database (or signed tokens) via the endpoint's `authorizer` option.
  class PreviewGrantRegistry
    def initialize
      @grants = {}
      @mutex  = Mutex.new
    end

    # Issues a new {PreviewGrant} bound to `uploaded_file` and `start_offset..end_offset`.
    def issue(uploaded_file, start_offset:, end_offset:, **options)
      grant = PreviewGrant.new(file: uploaded_file, start_offset: start_offset,
                               end_offset: end_offset, **options)
      synchronize { @grants[grant.token] = grant }
      grant
    end

    # Finds the grant issued for the given bearer token. Expiry is enforced
    # by the endpoint (and audited there as `grant_expired`), so an expired
    # grant is returned and rejected at the authorization layer.
    def find(token)
      return nil if token.nil? || token.to_s.empty?

      synchronize { @grants[token.to_s] }
    end

    def revoke(token)
      synchronize { @grants.delete(token.to_s) }
    end

    def size
      synchronize { @grants.size }
    end

    # Rack authorizer adapter: resolves the grant from `?grant=` or an
    # `Authorization: Bearer <token>` header.
    def resolve_request(request)
      token = request.params["grant"]
      token ||= request.get_header("HTTP_AUTHORIZATION")&.sub(/\ABearer\s+/i, "")
      find(token)
    end

    private

    def synchronize(&block)
      @mutex.synchronize(&block)
    end
  end

  # Append-only audit trail for preview authorization and streaming. Each event
  # is a plain hash with a monotonic sequence number and UTC timestamp; the
  # log can additionally mirror every event as a JSON Lines record to an IO or
  # file path for offline review.
  class PreviewAuditLog
    def initialize(io: nil)
      @events = []
      @mutex  = Mutex.new
      @seq    = 0
      @io     = io
    end

    # Records one audit event and returns the stored entry.
    def record(event, **details)
      entry = nil
      synchronize do
        @seq += 1
        entry = { seq: @seq, time: Time.now.utc.iso8601(6), event: event }.merge(details)
        @events << entry
        if @io
          @io.write(JSON.generate(entry) + "\n")
          @io.flush if @io.respond_to?(:flush)
        end
      end
      entry
    end

    def events
      synchronize { @events.dup }
    end
    alias to_a events

    def for(event)
      events.select { |entry| entry[:event] == event }
    end

    # Writes the full trail as JSON Lines to `path`.
    def write_jsonl(path)
      File.open(path, "w") do |file|
        events.each { |entry| file.write(JSON.generate(entry) + "\n") }
      end
      path
    end

    def to_json(*args)
      JSON.generate(events, *args)
    end

    private

    def synchronize(&block)
      @mutex.synchronize(&block)
    end
  end

  # Rack application that serves a grant-bound byte interval from a Shrine
  # uploaded file. Authorization and range validation happen here, before any
  # Rack body (and therefore before any file IO) is created or opened.
  class PreviewRangeEndpoint
    def initialize(shrine_class:, authorizer:, audit_log: nil,
                   chunk_size: Plugins::PreviewRange::DEFAULT_CHUNK_SIZE,
                   disposition: "inline", cache_control: "private, no-store",
                   content_type: nil)
      @shrine_class = shrine_class
      @authorizer   = authorizer
      @audit        = audit_log || PreviewAuditLog.new
      @chunk_size   = chunk_size
      @disposition   = disposition
      @cache_control = cache_control
      @content_type = content_type
    end

    attr_reader :audit

    def call(env)
      request = Rack::Request.new(env)

      unless request.get?
        return error_response(405, "Method Not Allowed", "GET")
      end

      grant = @authorizer.call(request)
      if grant.nil?
        @audit.record("preview_denied", reason: "missing_or_invalid_grant",
                      method: request.request_method, path_info: request.path_info,
                      grant_param_present: request.params.key?("grant"),
                      bearer_present: request.get_header("HTTP_AUTHORIZATION") ? true : false)
        return error_response(403, "Preview authorization is required")
      end

      if grant.expired?
        @audit.record("preview_denied", grant_id: grant.id,
                      reason: "grant_expired", file: grant.file_identity)
        return error_response(403, "Preview authorization has expired")
      end

      begin
        interval = PreviewByteRange.resolve(grant.range, file_size: grant.file_size)
      rescue PreviewByteRange::InvalidRange => error
        @audit.record("preview_denied", grant_id: grant.id, reason: "range_not_satisfiable",
                      range: grant.to_h[:range], file: grant.file_identity, message: error.message)
        return error_response(416, "Approved preview range is not available for this file")
      end

      @audit.record("preview_authorized", grant_id: grant.id, ticket: grant.ticket,
                    file: grant.file_identity, range: interval.to_h,
                    chunk_size: @chunk_size)

      headers = response_headers(grant, interval)
      body    = PreviewRangeBody.new(grant: grant, interval: interval,
                                      chunk_size: @chunk_size, audit: @audit)

      headers = Rack::Headers[headers] if Rack.release >= "3"

      [206, headers, body]
    end

    def inspect
      "#<#{@shrine_class.inspect}::PreviewRangeEndpoint>"
    end
    alias to_s inspect

    private

    def response_headers(grant, interval)
      {
        "Content-Length"      => interval.length.to_s,
        "Content-Type"        => content_type_for(grant),
        "Content-Disposition" => disposition_header(grant),
        "Content-Range"       => "bytes #{interval.begin_offset}-#{interval.end_offset}/#{grant.file_size}",
        "Accept-Ranges"       => "none",
        "Cache-Control"       => @cache_control,
        "X-Preview-Grant-Id"  => grant.id,
      }.compact
    end

    def content_type_for(grant)
      @content_type || grant.content_type ||
        Rack::Mime.mime_type(".#{grant.file.extension}", "application/octet-stream")
    end

    def disposition_header(grant)
      filename = sanitize_filename(grant.filename)
      "#{@disposition}; filename=\"#{filename}\""
    end

    def sanitize_filename(filename)
      filename = File.basename(filename.to_s)
      filename = filename.gsub(/[\"\x00-\x1f\\]/, "_")
      filename.empty? ? "preview" : filename
    end

    def error_response(status, message, allow = nil)
      headers = { "Content-Type" => "text/plain; charset=utf-8" }
      headers["Allow"] = allow if allow
      headers["Content-Length"] = message.bytesize.to_s
      headers = Rack::Headers[headers] if Rack.release >= "3"
      @audit.record("preview_error_response", status: status, message: message)
      [status, headers, [message]]
    end
  end

  # Rack response body that streams exactly the approved interval.
  #
  # The underlying file is opened lazily on the first `#each` (that is, when
  # the Rack server starts consuming the response), and closed when the server
  # calls `#close` - including when consumption stopped early because the
  # client went away. Fixed-size read blocks are scanned from the start of the
  # local file and each block is intersected with the approved interval, so a
  # block boundary cutting through the interval only ever produces the exact
  # approved bytes.
  class PreviewRangeBody
    attr_reader :grant, :interval, :chunk_size, :audit

    def initialize(grant:, interval:, chunk_size:, audit: nil)
      @grant       = grant
      @interval    = interval
      @chunk_size  = chunk_size
      @audit       = audit
      @io          = nil
      @started     = false
      @finished    = false
      @closed      = false
      @delivered   = 0
      @chunk_count = 0
      @block_count = 0
    end

    # Streams the approved bytes, yielding one string per intersected read
    # block. Returns an enumerator when no block is given.
    def each
      return enum_for(:each) unless block_given?

      @started = true
      @io = @grant.file.open
      audit&.record("preview_stream_opened", grant_id: grant.id,
                    file: grant.file_identity, chunk_size: chunk_size)

      bytes_scanned = 0

      loop do
        chunk = @io.read(chunk_size)
        break if chunk.nil?

        block_begin = bytes_scanned
        block_end   = bytes_scanned + chunk.bytesize - 1
        @block_count += 1

        emit_block(chunk, block_begin, block_end) do |data, absolute_offset|
          @delivered   += data.bytesize
          @chunk_count += 1
          audit&.record("preview_chunk_yielded", grant_id: grant.id,
                        chunk_index: @chunk_count, offset: absolute_offset,
                        bytes: data.bytesize, block_index: @block_count)
          yield data
        end

        bytes_scanned += chunk.bytesize
        break if block_end >= interval.end_offset
      end

      @finished = true
      verify_delivery!
      audit&.record("preview_stream_completed", grant_id: grant.id,
                    delivered_bytes: @delivered, chunk_count: @chunk_count,
                    block_count: @block_count)
    rescue StandardError => error
      audit&.record("preview_stream_error", grant_id: grant.id,
                    error: error.class.name, message: error.message,
                    delivered_bytes: @delivered, chunk_count: @chunk_count)
      raise
    end

    # Rack calls this after the response is sent or aborted. Closes the
    # underlying stream exactly once and records whether the interval was
    # fully consumed or stopped early.
    def close
      return if @closed
      @closed = true

      underlying_closed = false
      begin
        if grant.file.opened?
          io = @grant.file.to_io
          grant.file.close
          underlying_closed = io.respond_to?(:closed?) && io.closed?
        end
      ensure
        audit&.record("preview_stream_closed", grant_id: grant.id,
                      completed: @finished, started: @started,
                      delivered_bytes: @delivered, chunk_count: @chunk_count,
                      block_count: @block_count, underlying_closed: underlying_closed)
      end
    end

    # Exact length of the approved representation, used by Rack consumers that
    # ask for the body size without iterating.
    def bytesize
      interval.length
    end

    def finished?
      @finished
    end

    def closed?
      @closed
    end

    private

    def emit_block(chunk, block_begin, block_end)
      if block_begin > interval.end_offset
        audit_block(block_begin, block_end, chunk.bytesize, "after_range", 0)
        return
      end

      if block_begin >= interval.begin_offset && block_end <= interval.end_offset
        audit_block(block_begin, block_end, chunk.bytesize, "whole", chunk.bytesize)
        yield chunk, block_begin
      elsif block_end >= interval.begin_offset && block_begin <= interval.end_offset
        slice_begin = [block_begin, interval.begin_offset].max - block_begin
        slice_end   = [block_end, interval.end_offset].min - block_begin
        emitted     = chunk.byteslice(slice_begin..slice_end)
        audit_block(block_begin, block_end, chunk.bytesize, "sliced", emitted.bytesize,
                     slice_begin: slice_begin, slice_end: slice_end)
        yield emitted, block_begin + slice_begin
      else
        audit_block(block_begin, block_end, chunk.bytesize, "before_range", 0)
      end
    end

    def audit_block(block_begin, block_end, block_bytes, decision, emitted_bytes, extra = {})
      audit&.record("preview_block_read", grant_id: grant.id, block_index: @block_count,
                    block_offset: block_begin, block_end: block_end,
                    block_bytes: block_bytes, decision: decision,
                    emitted_bytes: emitted_bytes, **extra)
    end

    def verify_delivery!
      unless @delivered == interval.length
        raise Shrine::Error,
              "preview range delivery mismatch for grant #{grant.id}: " \
              "expected #{interval.length} bytes, delivered #{@delivered}"
      end
    end
  end
end
