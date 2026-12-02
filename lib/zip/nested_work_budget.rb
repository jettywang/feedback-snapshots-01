# frozen_string_literal: true

require 'json'
require 'digest'
require 'fileutils'
require 'stringio'

module Zip
  # Controlled work shares for reading ZIP archives nested inside a package.
  #
  # The ticket-attachment service reads an outer file package and may find a
  # legitimate small ZIP inside it (for example `attachments/inner.zip`).
  # Reading such a package does two kinds of work that must be metered
  # separately:
  #
  # * **Parent/layer work** (`role: :parent`) is the work of opening and
  #   indexing an archive layer and of handling a nested-ZIP member so the
  #   next layer can be unpacked.
  # * **Ordinary-file work** (`role: :file`) is the actual reading and
  #   delivery of a normal member's content.
  #
  # A {Budget} assigns each layer its own share limits for both roles. Quotas
  # are scoped to one `Processor` run and one layer, so exhausting the inner
  # layer's share never consumes the outer layer's share and never pollutes a
  # traversal in the opposite entry order. When a share would be crossed the
  # processor stops at the concrete layer and returns a {StopReceipt}; the
  # {ProcessingRecord} checkpoint keeps every completed member, so a later
  # run against the same input only reports the still-missing members as new
  # outputs.
  #
  # The implementation builds on the normal rubyzip read boundaries
  # (`Zip::File#entries` / `Zip::File#get_input_stream` and
  # `Zip::File.open_buffer` for nested bytes); it does not shell out.
  #
  # @example Full inspection with generous shares
  #   record = Zip::NestedWorkBudget::ProcessingRecord.new(
  #     path: 'work/record.json', input: nil, order: :archive)
  #   result = Zip::NestedWorkBudget::Processor.new(
  #     input_path: 'ticket-package.zip',
  #     record: record,
  #     budget: Zip::NestedWorkBudget::Budget.new,
  #     order: :archive).run
  #   result.completed? # => true
  #
  # @example Quota stop followed by a resumable continuation
  #   tight = Budget.new(layer_shares: {
  #     'attachments/inner-ticket.zip' => SharePolicy.new(parent: 100, file: 1)
  #   })
  #   stopped = Processor.new(input_path:, record: record, budget: tight,
  #                            receipt_path: 'stop-receipt.json').run
  #   stopped.stopped? # => true; stopped.receipt.layer[:id] # => inner layer
  #
  #   loaded = ProcessingRecord.load('work/record.json')
  #   resumed = Processor.new(input_path:, record: loaded,
  #                           budget: Budget.new).run
  #   resumed.new_member_ids # => only the members not completed before
  module NestedWorkBudget
    SCHEMA_VERSION = 1

    # Stable id of the outermost package layer in records and receipts.
    ROOT_LAYER_ID = 'outer'

    # Work-share units charged for each kind of handling step. Every step is
    # one share by default; the constants make the metering explicit and
    # reproducible for callers that want to reason about the record.
    DEFAULT_COSTS = {
      layer_open: 1,       # open + index one archive layer
      entry_scan: 1,       # inspect one member's directory record
      container_member: 1, # read a nested-ZIP member to descend a layer
      file_member: 1       # read + deliver one ordinary file member
    }.freeze

    ZIP_LOCAL_MAGIC = +"PK\x03\x04".b
    ZIP_EMPTY_MAGIC = +"PK\x05\x06".b

    # Raised when the processing record is reused for a different input.
    class InputIdentityMismatch < StandardError; end

    # Raised internally when a layer's work-share limit would be exceeded.
    # The processor turns this into a {StopReceipt}; callers normally receive
    # the receipt on the result instead of rescuing this exception.
    class BudgetExhausted < StandardError
      attr_reader :layer_id, :depth, :role, :kind, :limit, :used,
                  :requested, :member_name

      def initialize(layer_id:, depth:, role:, kind:, limit:, used:,
                     requested:, member_name:)
        @layer_id = layer_id
        @depth = depth
        @role = role.to_s
        @kind = kind.to_s
        @limit = limit
        @used = used
        @requested = requested
        @member_name = member_name
        super("work share exhausted at layer #{layer_id} " \
              "(#{@role}/#{@kind}): limit=#{limit} used=#{used} " \
              "requested=#{requested} member=#{member_name.inspect}")
      end

      # Machine-readable description of the exhausted quota.
      def quota_h
        {
          role: @role,
          kind: @kind,
          limit: @limit,
          used: @used,
          requested: @requested
        }
      end
    end

    # Per-layer share limits for the parent/layer and ordinary-file meters.
    # `nil` means that role is unlimited for the layer.
    class SharePolicy
      attr_reader :parent_limit, :file_limit

      # @param parent [Integer, nil] max parent/layer work shares for a layer
      # @param file [Integer, nil] max ordinary-file delivery shares for a layer
      def initialize(parent: nil, file: nil)
        @parent_limit = normalize(parent, :parent)
        @file_limit = normalize(file, :file)
      end

      # @return [Hash{String=>Integer,nil}] JSON-friendly limits
      def describe
        { 'parent' => @parent_limit, 'file' => @file_limit }
      end

      private

      def normalize(value, role)
        return nil if value.nil?

        parsed = begin
          Integer(value)
        rescue ArgumentError => e
          raise ArgumentError,
                "#{role} share limit must be an integer: #{value.inspect} (#{e.message})"
        end
        raise ArgumentError, "#{role} share limit must be non-negative" if parsed.negative?

        parsed
      end
    end

    # Allocates {SharePolicy}s to layers and meters charges for one run.
    # Accounts start empty for every `Processor` run: the budget belongs to
    # one call and layer, while cumulative work lives in the
    # {ProcessingRecord}.
    class Budget
      attr_reader :max_depth, :costs, :policies, :default_policy, :accounts

      # @param layer_shares [Hash{String=>SharePolicy}] limits keyed by layer id
      # @param default [SharePolicy] policy for layers without an explicit entry
      # @param max_depth [Integer] deepest nesting level that may be descended
      # @param costs [Hash{Symbol=>Integer}] work units per handling step
      def initialize(layer_shares: {}, default: SharePolicy.new, max_depth: 4,
                     costs: DEFAULT_COSTS.dup)
        @policies = layer_shares.transform_keys(&:to_s)
        @default_policy = default
        @max_depth = Integer(max_depth)
        @costs = costs.transform_keys(&:to_sym)
        @accounts = {}
      end

      # @param layer_id [String] stable layer id (`outer` or member path chain)
      # @return [SharePolicy]
      def policy_for(layer_id)
        @policies[layer_id] || @default_policy
      end

      # @param layer_id [String]
      # @param depth [Integer]
      # @param path [String, nil] human-readable archive path
      # @param parent_layer_id [String, nil]
      # @return [LayerAccount]
      def account(layer_id, depth:, path: nil, parent_layer_id: nil)
        @accounts[layer_id] ||= LayerAccount.new(
          layer_id, depth: depth, path: path, parent_layer_id: parent_layer_id)
      end

      # Charge `units` work shares of `role` (`:parent` or `:file`) at a layer.
      #
      # @raise [BudgetExhausted] if the charge crosses the layer/role limit
      def charge!(layer_id, role, units, depth:, member_name: nil, kind: nil)
        account = @accounts[layer_id] || account(layer_id, depth: depth)
        policy = policy_for(layer_id)
        limit = role == :parent ? policy.parent_limit : policy.file_limit
        used = role == :parent ? account.parent_work : account.file_work

        if limit && used + units > limit
          raise BudgetExhausted.new(
            layer_id: layer_id, depth: account.depth, role: role, kind: kind,
            limit: limit, used: used, requested: units, member_name: member_name)
        end

        account.add(role, units)
        account
      end

      # @return [Hash] JSON-friendly budget configuration
      def describe
        {
          'max_depth' => @max_depth,
          'default' => @default_policy.describe,
          'layers' => @policies.transform_values(&:describe),
          'costs' => @costs.transform_keys(&:to_s)
        }
      end
    end

    # Runtime counters for one layer during a single run.
    class LayerAccount
      attr_reader :layer_id, :depth, :path, :parent_layer_id,
                  :parent_work, :file_work, :entries_seen,
                  :ordinary_completed, :containers_completed, :bytes_read

      def initialize(layer_id, depth:, path: nil, parent_layer_id: nil)
        @layer_id = layer_id
        @depth = depth
        @path = path
        @parent_layer_id = parent_layer_id
        @parent_work = 0
        @file_work = 0
        @entries_seen = 0
        @ordinary_completed = 0
        @containers_completed = 0
        @bytes_read = 0
      end

      def add(role, units)
        if role == :parent
          @parent_work += units
        else
          @file_work += units
        end
      end

      def note_entry!
        @entries_seen += 1
      end

      def note_ordinary_completed!
        @ordinary_completed += 1
      end

      def note_container_completed!
        @containers_completed += 1
      end

      def add_bytes(count)
        @bytes_read += count
      end
    end

    # Stable identity for a member inside a particular input and layer.
    # Binding the input digest, layer path, entry name and zip metadata keeps
    # resume deduplication honest even when entry order changes.
    module MemberKey
      def self.id(input_sha256, layer_id, name, crc, size)
        [input_sha256, layer_id, name, crc.to_i, size.to_i].join('|')
      end
    end

    # The explicit receipt produced when a run stops at a concrete layer.
    class StopReceipt
      attr_reader :receipt_id, :stopped_at, :input, :layer, :reason, :quota,
                  :pending_member, :completed_member_ids, :record_path, :message

      def initialize(input:, layer:, reason:, quota:, pending_member:,
                     completed_member_ids:, record_path:, message:)
        @receipt_id = "stop-#{Time.now.utc.strftime('%Y%m%dT%H%M%SZ')}-" \
                      "#{Digest::SHA256.hexdigest(layer[:id].to_s + pending_member.to_s)[0, 8]}"
        @stopped_at = Time.now.utc.iso8601
        @input = input
        @layer = layer
        @reason = reason
        @quota = quota
        @pending_member = pending_member
        @completed_member_ids = completed_member_ids
        @record_path = record_path
        @message = message
      end

      # @return [Hash] JSON-friendly receipt
      def to_h
        {
          'schema' => 'zip-nested-work-budget/stop-receipt/1',
          'receipt_id' => @receipt_id,
          'status' => 'stopped',
          'reason' => @reason,
          'stopped_at' => @stopped_at,
          'input' => @input,
          'layer' => stringify_keys(@layer),
          'quota' => stringify_keys(@quota),
          'pending_member' => @pending_member,
          'completed_member_ids' => @completed_member_ids,
          'record_path' => @record_path,
          'message' => @message
        }
      end

      # Write the receipt as pretty JSON and return the path.
      def write_json(path)
        FileUtils.mkdir_p(::File.dirname(path))
        ::File.write(path, JSON.pretty_generate(to_h) + "\n")
        path
      end

      private

      def stringify_keys(hash)
        hash.each_with_object({}) do |(key, value), out|
          out[key.to_s] = value
        end
      end
    end

    # Persistent, resumable processing record for one input package.
    #
    # The record is a JSON checkpoint: completed member outputs are keyed by
    # {MemberKey} ids, per-layer cumulative work is kept in `layers`, and every
    # invocation appends an `attempts` entry with the work it actually did and
    # the ids it newly completed or reused.
    class ProcessingRecord
      attr_reader :path
      attr_accessor :schema_version, :input, :order, :status, :layers,
                    :members, :attempts, :stop, :resume_cursor,
                    :skipped_layers, :created_at, :updated_at

      def initialize(path:, input: nil, order: :archive)
        @path = path
        if ::File.exist?(path)
          load!
          return
        end

        @schema_version = SCHEMA_VERSION
        @input = input || {}
        @order = order.to_s
        @status = 'in_progress'
        @layers = {}
        @members = {}
        @attempts = []
        @stop = nil
        @resume_cursor = nil
        @skipped_layers = []
        now = Time.now.utc.iso8601
        @created_at = now
        @updated_at = now
      end

      # Load an existing checkpoint (see {#initialize}).
      def self.load(path)
        new(path: path)
      end

      # Bind the record to the digest/path of the package being processed.
      # A record created without identity adopts the first input it sees; a
      # later different input is rejected so a checkpoint can never be reused
      # for another package.
      def assert_input!(identity)
        if @input.empty?
          @input = identity
        elsif @input['sha256'] != identity['sha256'] ||
              @input['path'] != identity['path']
          raise InputIdentityMismatch,
                "record #{@path} is bound to #{@input['path']} " \
                "(sha256 #{@input['sha256']}), not #{identity['path']} " \
                "(sha256 #{identity['sha256']})"
        end
      end

      def completed?(member_id)
        @members.key?(member_id)
      end

      def add_member!(member)
        @members[member['id']] = member
      end

      def member_records
        @members.values
      end

      def layer_hash(layer_id)
        @layers[layer_id]
      end

      def ensure_layer!(layer_id, depth:, path: nil, parent_layer_id: nil)
        @layers[layer_id] ||= {
          'layer_id' => layer_id,
          'depth' => depth,
          'path' => path,
          'parent_layer_id' => parent_layer_id,
          'parent_work' => 0,
          'file_work' => 0,
          'entries_seen' => 0,
          'ordinary_completed' => 0,
          'containers_completed' => 0,
          'bytes_read' => 0,
          'status' => 'active'
        }
      end

      def charge_work!(layer_id, role, units)
        key = role.to_s == 'parent' ? 'parent_work' : 'file_work'
        @layers.fetch(layer_id)[key] += units
        bump_attempt_work!(layer_id, key, units)
      end

      def note_entry!(layer_id)
        @layers.fetch(layer_id)['entries_seen'] += 1
        bump_attempt_work!(layer_id, 'entries_seen', 1)
      end

      def note_bytes!(layer_id, count)
        @layers.fetch(layer_id)['bytes_read'] += count
        bump_attempt_work!(layer_id, 'bytes_read', count)
      end

      def note_ordinary_completed!(layer_id)
        @layers.fetch(layer_id)['ordinary_completed'] += 1
      end

      def note_container_completed!(layer_id)
        @layers.fetch(layer_id)['containers_completed'] += 1
      end

      def set_layer_status!(layer_id, status)
        layer = @layers[layer_id]
        layer['status'] = status if layer
      end

      def add_skipped_layer!(receipt_h)
        @skipped_layers << receipt_h
      end

      # Start a new invocation attempt and return its mutable hash.
      def begin_attempt!(budget_description)
        attempt = {
          'attempt' => @attempts.length + 1,
          'started_at' => Time.now.utc.iso8601,
          'order' => @order,
          'budget' => budget_description,
          'status' => 'running',
          'new_member_ids' => [],
          'reused_member_ids' => [],
          'layer_work' => {}
        }
        @attempts << attempt
        @attempt_work = Hash.new do |hash, layer_id|
          hash[layer_id] = {
            'parent_work' => 0, 'file_work' => 0,
            'entries_seen' => 0, 'bytes_read' => 0
          }
        end
        attempt
      end

      def current_attempt_number
        @attempts.last ? @attempts.last['attempt'] : 0
      end

      def finish_attempt!(status, new_ids, reused_ids, stop: nil)
        attempt = @attempts.last
        attempt['finished_at'] = Time.now.utc.iso8601
        attempt['status'] = status
        attempt['new_member_ids'] = new_ids
        attempt['reused_member_ids'] = reused_ids
        attempt['layer_work'] = @attempt_work.transform_values(&:dup) if @attempt_work
        attempt['stop'] = stop ? stop.to_h : nil
        @attempt_work = nil
        @status = status == 'completed' ? 'completed' : 'stopped'
        @stop = stop ? stop.to_h : nil
        @updated_at = Time.now.utc.iso8601
      end

      def set_cursor!(cursor)
        @resume_cursor = cursor
      end

      # Atomically persist the record as pretty JSON.
      def save!
        @updated_at = Time.now.utc.iso8601
        FileUtils.mkdir_p(::File.dirname(@path))
        tmp_path = "#{@path}.tmp-#{Process.pid}"
        ::File.write(tmp_path, JSON.pretty_generate(to_h) + "\n")
        ::File.rename(tmp_path, @path)
        @path
      end

      # @return [Hash] JSON-friendly checkpoint
      def to_h
        {
          'schema' => 'zip-nested-work-budget/record/1',
          'schema_version' => SCHEMA_VERSION,
          'input' => @input,
          'order' => @order,
          'status' => @status,
          'created_at' => @created_at,
          'updated_at' => @updated_at,
          'resume_cursor' => @resume_cursor,
          'stop' => @stop,
          'skipped_layers' => @skipped_layers,
          'layers' => @layers,
          'members' => @members.values,
          'attempts' => @attempts
        }
      end

      private

      def bump_attempt_work!(layer_id, key, delta)
        return unless @attempt_work

        @attempt_work[layer_id][key] += delta
      end

      def load!
        data = JSON.parse(::File.read(@path))
        @schema_version = data['schema_version'] || SCHEMA_VERSION
        @input = data['input'] || {}
        @order = data['order'] || 'archive'
        @status = data['status'] || 'in_progress'
        @layers = data['layers'] || {}
        @members = {}
        (data['members'] || []).each { |member| @members[member['id']] = member }
        @attempts = data['attempts'] || []
        @stop = data['stop']
        @resume_cursor = data['resume_cursor']
        @skipped_layers = data['skipped_layers'] || []
        @created_at = data['created_at']
        @updated_at = data['updated_at']
      end
    end

    # Outcome of one processor invocation.
    class RunResult
      attr_reader :status, :order, :record, :trace, :new_member_ids,
                  :reused_member_ids, :receipt, :skipped_layers, :input

      def initialize(status:, order:, record:, trace:, new_member_ids:,
                     reused_member_ids:, input:, receipt: nil,
                     skipped_layers: [])
        @status = status.to_s
        @order = order.to_s
        @record = record
        @trace = trace
        @new_member_ids = new_member_ids
        @reused_member_ids = reused_member_ids
        @input = input
        @receipt = receipt
        @skipped_layers = skipped_layers
      end

      def completed?
        @status == 'completed'
      end

      def stopped?
        @status == 'stopped'
      end

      # JSON-friendly view used by the demo's per-order reports.
      def view_h
        {
          'schema' => 'zip-nested-work-budget/view/1',
          'status' => @status,
          'order' => @order,
          'input' => @input,
          'layers' => @record.layers,
          'members' => @record.member_records,
          'trace' => @trace,
          'new_member_ids' => @new_member_ids,
          'reused_member_ids' => @reused_member_ids,
          'skipped_layers' => @skipped_layers.map(&:to_h),
          'stop_receipt' => @receipt&.to_h,
          'record_path' => @record.path
        }
      end
    end

    # Traverses an outer package and its nested ZIP layers through rubyzip,
    # applying per-layer shares and updating a {ProcessingRecord}.
    #
    # Two entry orders are supported:
    #
    # * `:archive` — the central-directory/physical entry order rubyzip
    #   returns (`Zip::File#entries`).
    # * `:name` — entries sorted by logical member name within each layer.
    class Processor
      READ_CHUNK = 64 * 1024

      # @param input_path [String] path to the outer package ZIP
      # @param record [ProcessingRecord] checkpoint (created or loaded)
      # @param budget [Budget] per-layer shares for this invocation
      # @param order [Symbol] `:archive` or `:name`
      # @param output_dir [String, nil] if given, ordinary files are written
      #   here under a layer-mirrored safe relative path
      # @param receipt_path [String, nil] write the stop receipt JSON here
      # @param stop_policy [Symbol] `:halt` stops the whole run on exhaustion;
      #   `:skip_layer` seals only the exhausted nested layer and continues
      #   with adjacent members
      def initialize(input_path:, record:, budget: nil, order: :archive,
                     output_dir: nil, receipt_path: nil, stop_policy: :halt)
        @input_path = input_path
        @record = record
        @budget = budget || Budget.new
        @order = order.to_sym
        @output_dir = output_dir
        @receipt_path = receipt_path
        @stop_policy = stop_policy.to_sym
        @input_identity = compute_identity(input_path)
        @record.assert_input!(@input_identity)
        @trace = []
        @new_ids = []
        @reused_ids = []
        @skipped_layers = []
        @seq = 0
        @attempt_number = 0
      end

      # Run the traversal. Always returns a {RunResult}; a quota stop is
      # reported as `status: 'stopped'` with a receipt rather than raised.
      def run
        @attempt_number = @record.begin_attempt!(@budget.describe)['attempt']
        @record.ensure_layer!(ROOT_LAYER_ID, depth: 0,
                              path: ::File.basename(@input_path))
        @record.save!

        begin
          charge_parent!(ROOT_LAYER_ID, 0, :layer_open,
                         @budget.costs[:layer_open], nil)
          Zip::File.open(@input_path) do |zf|
            visit_zip!(zf, layer_id: ROOT_LAYER_ID, depth: 0,
                       archive_path: ::File.basename(@input_path))
          end
        rescue BudgetExhausted => ex
          return handle_halt_stop(ex)
        end

        status = @skipped_layers.empty? ? 'completed' : 'completed_with_skips'
        @record.finish_attempt!(status, @new_ids, @reused_ids)
        @record.set_cursor!(nil)
        @record.save!

        RunResult.new(
          status: status, order: @order, record: @record, trace: @trace,
          new_member_ids: @new_ids, reused_member_ids: @reused_ids,
          input: @input_identity, skipped_layers: @skipped_layers)
      end

      private

      def compute_identity(path)
        raise Errno::ENOENT, "outer package not found: #{path}" unless ::File.file?(path)

        digest = Digest::SHA256.new
        ::File.open(path, 'rb') do |file|
          while (chunk = file.read(READ_CHUNK))
            digest.update(chunk)
          end
        end
        {
          'path' => ::File.expand_path(path),
          'size' => ::File.size(path),
          'sha256' => digest.hexdigest
        }
      end

      def ordered_entries(zf)
        entries = zf.entries.to_a
        case @order
        when :name
          entries.sort_by { |entry| entry.name.to_s }
        else
          entries
        end
      end

      # Visit every entry of one opened archive layer. Returns `true` when the
      # layer was fully processed and `false` when it was sealed after a
      # budget exhaustion under the `:skip_layer` policy.
      def visit_zip!(zf, layer_id:, depth:, archive_path:)
        ordered_entries(zf).each do |entry|
          next if entry.directory?

          begin
            process_entry!(zf, entry, layer_id, depth)
          rescue BudgetExhausted => ex
            if @stop_policy == :halt || depth.zero?
              raise
            end

            seal_skipped_layer!(ex, layer_id)
            return false
          end
        end

        @record.set_layer_status!(layer_id, 'completed') if layer_active?(layer_id)
        true
      end

      def layer_active?(layer_id)
        layer = @record.layer_hash(layer_id)
        layer.nil? || layer['status'] == 'active'
      end

      def process_entry!(zf, entry, layer_id, depth)
        name = entry.name.to_s
        member_id = MemberKey.id(
          @input_identity['sha256'], layer_id, name, entry.crc, entry.size)

        if @record.completed?(member_id)
          @reused_ids << member_id
          @trace << trace_event('reused', layer_id, depth, entry, role: nil, units: 0)
          return
        end

        # Inspecting the member's directory record is parent/layer work.
        charge_parent!(layer_id, depth, :entry_scan,
                       @budget.costs[:entry_scan], name)
        @record.note_entry!(layer_id)

        zf.get_input_stream(entry) do |io|
          head = (io.read(4) || +'').b
          if zip_signature?(head)
            process_archive_entry!(entry, io, head, layer_id, depth, name, member_id)
          else
            process_file_entry!(entry, io, head, layer_id, depth, name, member_id)
          end
        end
      end

      def zip_signature?(head)
        head.start_with?(ZIP_LOCAL_MAGIC) || head.start_with?(ZIP_EMPTY_MAGIC)
      end

      def process_file_entry!(entry, io, head, layer_id, depth, name, member_id)
        units = @budget.costs[:file_member]
        @budget.charge!(layer_id, :file, units, depth: depth,
                        member_name: name, kind: 'file_member')
        @record.charge_work!(layer_id, :file, units)

        digest = Digest::SHA256.new
        digest.update(head)
        bytes = head.bytesize
        deliverable_rel = nil

        if @output_dir
          deliverable_rel = safe_rel_path(layer_id, name)
          destination = ::File.join(@output_dir, deliverable_rel)
          FileUtils.mkdir_p(::File.dirname(destination))
          ::File.open(destination, 'wb') do |out|
            out.write(head)
            pump_stream(io) do |chunk|
              digest.update(chunk)
              bytes += chunk.bytesize
              out.write(chunk)
            end
          end
        else
          pump_stream(io) do |chunk|
            digest.update(chunk)
            bytes += chunk.bytesize
          end
        end

        @record.note_bytes!(layer_id, bytes)
        member = {
          'id' => member_id,
          'kind' => 'file',
          'role' => 'file',
          'layer_id' => layer_id,
          'depth' => depth,
          'name' => name,
          'crc' => entry.crc,
          'size' => entry.size,
          'bytes_read' => bytes,
          'content_sha256' => digest.hexdigest,
          'deliverable_path' => deliverable_rel,
          'completed_at' => Time.now.utc.iso8601,
          'attempt' => @attempt_number
        }
        @record.add_member!(member)
        @record.note_ordinary_completed!(layer_id)
        @new_ids << member_id
        @record.set_cursor!('layer_id' => layer_id, 'member' => name, 'id' => member_id)
        @trace << trace_event('completed', layer_id, depth, entry,
                              role: 'file', units: units,
                              extra: { 'bytes' => bytes,
                                       'content_sha256' => digest.hexdigest })
      end

      def process_archive_entry!(entry, io, head, layer_id, depth, name, member_id)
        units = @budget.costs[:container_member]
        @budget.charge!(layer_id, :parent, units, depth: depth,
                        member_name: name, kind: 'container_member')
        @record.charge_work!(layer_id, 'parent', units)

        parts = [head]
        bytes = head.bytesize
        pump_stream(io) do |chunk|
          parts << chunk
          bytes += chunk.bytesize
        end
        zip_bytes = parts.join
        @record.note_bytes!(layer_id, bytes)
        nested_sha = Digest::SHA256.hexdigest(zip_bytes)

        child_id = child_layer_id(layer_id, name)
        child_depth = depth + 1

        if child_depth > @budget.max_depth
          member = archive_member_hash(entry, member_id, layer_id, depth, name,
                                       bytes, nested_sha, child_id,
                                       descent: 'denied_max_depth')
          @record.add_member!(member)
          @new_ids << member_id
          @trace << trace_event('denied', layer_id, depth, entry,
                              role: 'parent', units: units,
                              extra: { 'reason' => 'max_depth', 'child_layer_id' => child_id })
          return
        end

        @record.ensure_layer!(child_id, depth: child_depth, path: name,
                             parent_layer_id: layer_id)
        open_units = @budget.costs[:layer_open]
        @budget.charge!(child_id, :parent, open_units, depth: child_depth,
                        member_name: nil, kind: 'layer_open')
        @record.charge_work!(child_id, 'parent', open_units)

        child_completed = false
        Zip::File.open_buffer(StringIO.new(zip_bytes)) do |child_zf|
          child_completed = visit_zip!(child_zf, layer_id: child_id,
                                       depth: child_depth, archive_path: name)
        end
        return unless child_completed

        child_entries = @record.layer_hash(child_id)['entries_seen']
        member = archive_member_hash(entry, member_id, layer_id, depth, name,
                                       bytes, nested_sha, child_id,
                                       descent: 'completed', child_entries: child_entries)
        @record.add_member!(member)
        @record.note_container_completed!(layer_id)
        @new_ids << member_id
        @record.set_cursor!('layer_id' => layer_id, 'member' => name, 'id' => member_id)
        @trace << trace_event('completed', layer_id, depth, entry,
                              role: 'parent', units: units,
                              extra: { 'bytes' => bytes,
                                       'nested_sha256' => nested_sha,
                                       'child_layer_id' => child_id,
                                       'child_entries' => child_entries })
      end

      def archive_member_hash(entry, member_id, layer_id, depth, name, bytes,
                              nested_sha, child_id, descent:, child_entries: nil)
        {
          'id' => member_id,
          'kind' => 'archive',
          'role' => 'parent',
          'layer_id' => layer_id,
          'depth' => depth,
          'name' => name,
          'crc' => entry.crc,
          'size' => entry.size,
          'bytes_read' => bytes,
          'nested_sha256' => nested_sha,
          'child_layer_id' => child_id,
          'child_entry_count' => child_entries,
          'descent' => descent,
          'completed_at' => Time.now.utc.iso8601,
          'attempt' => @attempt_number
        }
      end

      def charge_parent!(layer_id, depth, kind, units, member_name)
        @budget.charge!(layer_id, :parent, units, depth: depth,
                        member_name: member_name, kind: kind)
        @record.charge_work!(layer_id, 'parent', units)
      end

      def pump_stream(io)
        loop do
          chunk = io.read(READ_CHUNK)
          break if chunk.nil? || chunk.empty?

          yield chunk
        end
      end

      def child_layer_id(parent_id, entry_name)
        return entry_name if parent_id == ROOT_LAYER_ID

        "#{parent_id}/#{entry_name}"
      end

      # Map a member to a safe path inside `output_dir`, mirroring the layer
      # chain. Raises ArgumentError on traversal/absolute names.
      def safe_rel_path(layer_id, entry_name)
        segments = []
        segments << ROOT_LAYER_ID if layer_id == ROOT_LAYER_ID
        segments.concat(layer_id.split('/')) unless layer_id == ROOT_LAYER_ID
        segments.concat(entry_name.to_s.split('/'))
        segments.each do |segment|
          if segment.empty? || segment == '.' || segment == '..' ||
             segment.start_with?('\\') || segment.match?(/\A[a-zA-Z]:/)
            raise ArgumentError, "unsafe zip member path: #{entry_name.inspect}"
          end
        end
        segments.join('/')
      end

      def trace_event(status, layer_id, depth, entry, role:, units:, kind: nil,
                      extra: {})
        @seq += 1
        {
          'seq' => @seq,
          'status' => status,
          'layer_id' => layer_id,
          'depth' => depth,
          'member' => entry&.name,
          'role' => role.to_s,
          'kind' => kind.to_s,
          'units' => units,
          'crc' => entry&.crc,
          'size' => entry&.size
        }.merge(extra)
      end

      def layer_display_path(layer_id)
        layer_id == ROOT_LAYER_ID ? ::File.basename(@input_path) : layer_id
      end

      def build_receipt(ex, completed_ids)
        layer_h = {
          id: ex.layer_id,
          depth: ex.depth,
          path: layer_display_path(ex.layer_id)
        }
        role_label = ex.role == 'file' ? '普通文件交付' : '父层/归档'
        message = "已在第 #{ex.depth} 层（#{layer_h[:path]}，layer_id=#{ex.layer_id}）" \
                  "明确停止：#{role_label}工作份额（#{ex.kind}）已用尽，" \
                  "上限 #{ex.limit}、已用 #{ex.used}、本次需要 #{ex.requested}；" \
                  "待处理成员 #{ex.member_name.inspect} 未读取。" \
                  "已完成 #{completed_ids.length} 个成员并写入记录，" \
                  '提高该层份额后可用同一记录继续，已完成成员不会重复计为新输出。'

        StopReceipt.new(
          input: @input_identity,
          layer: layer_h,
          reason: 'layer_work_share_exhausted',
          quota: ex.quota_h,
          pending_member: ex.member_name,
          completed_member_ids: completed_ids,
          record_path: ::File.expand_path(@record.path),
          message: message)
      end

      def handle_halt_stop(ex)
        completed_ids = @record.member_records.map { |member| member['id'] }
        receipt = build_receipt(ex, completed_ids)
        @record.finish_attempt!('stopped', @new_ids, @reused_ids, stop: receipt)
        @record.save!
        receipt.write_json(@receipt_path) if @receipt_path
        RunResult.new(
          status: :stopped, order: @order, record: @record, trace: @trace,
          new_member_ids: @new_ids, reused_member_ids: @reused_ids,
          input: @input_identity, receipt: receipt)
      end

      def seal_skipped_layer!(ex, layer_id)
        receipt = build_receipt(ex, @record.member_records.map { |m| m['id'] })
        @record.set_layer_status!(layer_id, 'budget_exhausted')
        @record.add_skipped_layer!(receipt.to_h)
        @skipped_layers << receipt
        @trace << trace_event('layer_budget_exhausted', layer_id, ex.depth, nil,
                              role: ex.role, units: ex.requested, kind: ex.kind,
                              extra: { 'policy' => 'skip_layer',
                                       'pending_member' => ex.member_name,
                                       'limit' => ex.limit, 'used' => ex.used })
      end
    end

    # One-call convenience wrapper used by scripts and tests.
    #
    # @param input_path [String] outer package path
    # @param record_path [String] checkpoint JSON path
    # @param budget [Budget, nil]
    # @param order [Symbol] `:archive` or `:name`
    # @param options [Hash] forwarded to {Processor#initialize}
    # @return [RunResult]
    def self.run(input_path, record_path, budget: nil, order: :archive, **options)
      record = ProcessingRecord.new(path: record_path, order: order)
      Processor.new(
        input_path: input_path, record: record, budget: budget,
        order: order, **options).run
    end
  end
end
