# frozen_string_literal: true

module Zip
  # Writes a "shared" copy of an archive: only the member names, their
  # content, and the metadata explicitly approved for publication. This
  # backs `Zip::File#write_shared`.
  #
  # The output is a fresh `OutputStream` built from sanitized copies of
  # the entries, so none of the original extra fields reach either the
  # local headers or the central directory. The copies carry a
  # `sharedattributes` extra field holding just the approved values, plus
  # the standard DOS fields derived from the approved modification
  # time. Anything `OutputStream` adds on its own (zip64 when a size
  # needs it) is derived from the published data, not from the original
  # metadata.
  class SharedWriter # :nodoc:all
    SHARED_TIME_COMPONENTS = %i[mtime atime ctime].freeze

    def initialize(destination, entries, metadata)
      raise ArgumentError, 'metadata must be a Hash' unless metadata.kind_of?(::Hash)

      @destination = destination
      @entries = entries
      @metadata = normalize_metadata(metadata)
    end

    def write
      copies = @entries.filter_map do |entry|
        if entry.symlink?
          warn "WARNING: skipped symlink '#{entry.name}' when writing shared archive."
          next
        end

        [entry, build_shared_entry(entry, approved_metadata_for(entry))]
      end

      write_archive(copies)
      @destination
    end

    private

    def normalize_metadata(metadata)
      metadata.to_h do |key, value|
        name = key.kind_of?(::Zip::Entry) ? key.name : key.to_s
        unless value.kind_of?(::Hash) || value.kind_of?(::Symbol) || value.kind_of?(::Array)
          raise ArgumentError, "metadata for '#{name}' must be a Hash"
        end

        [name, value]
      end
    end

    def approved_metadata_for(entry)
      @metadata[entry.name] || {}
    end

    # Accepts a Hash of component => value, where a true value means "approve
    # the entry's existing value", a Time/Integer means "publish this instead",
    # and a nil/false value means "do not publish". An Array of component
    # names is shorthand for approving each of those from the entry.
    def resolve_metadata(entry, requested)
      requested = { permissions: true }.merge(requested) if requested == :permissions

      if requested.kind_of?(Array)
        requested = requested.to_h { |component| [component.to_sym, true] }
      end

      times = {}
      SHARED_TIME_COMPONENTS.each do |component|
        next unless requested.key?(component)

        value = requested[component]
        next if value.nil? || value == false

        value = entry.public_send(component) if value == true
        times[component] = value unless value.nil?
      end

      permissions = requested[:permissions]
      permissions = entry.unix_perms if permissions == true
      permissions = nil if permissions == false || permissions.nil?

      { times: times, permissions: permissions }
    end

    def build_shared_entry(entry, requested)
      metadata = resolve_metadata(entry, requested)
      copy = entry.dup
      copy.comment = ''
      copy.gp_flags &= Entry::EFS
      copy.external_file_attributes = 0
      copy.apply_shared_attributes!(times: metadata[:times],
                                    permissions: metadata[:permissions])

      # The original internal attributes can describe the content as text
      # or binary; that's not metadata we were asked to publish, so reset
      # it to the default.
      copy.internal_file_attributes = 1
      copy
    end

    def write_archive(copies)
      return write_to_io(copies) unless @destination.kind_of?(::String)

      if ::File.exist?(@destination) && ::File.lstat(@destination).size.zero?
        # An empty file can't be a source archive, so writing into it is safe.
        ::Zip::OutputStream.open(@destination, suppress_extra_fields: :zip64) do |zos|
          write_entries(zos, copies)
        end
      else
        write_to_io(copies, @destination)
      end
    end

    # Writes to a buffer first, then to the destination once the data has
    # been read back from the source entries, so the destination may be
    # the source archive itself.
    def write_to_io(copies, path = nil)
      buffer = ::Zip::OutputStream.write_buffer(
        ::StringIO.new, suppress_extra_fields: :zip64
      ) { |zos| write_entries(zos, copies) }

      if path
        ::File.binwrite(path, buffer.string)
      else
        @destination.write(buffer.string)
      end
    end

    def write_entries(zos, copies)
      copies.each do |entry, copy|
        zos.put_next_entry(copy)
        next if entry.directory?

        entry.get_input_stream { |is| ::Zip::IOExtras.copy_stream(zos, is) }
      end
    end
  end
end
