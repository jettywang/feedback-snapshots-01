# frozen_string_literal: true

require "zlib"

##
# Streams a .gem container and produces a confirmed description of its outer
# TAR members and of the files inside +data.tar.gz+.
#
# The inspection validates the two framing layers separately:
#
# * the outer TAR container: every 512-byte header, every declared member
#   payload and its 512-byte block padding must be fully readable;
# * the gzip layer: every compressed member must inflate to its terminator,
#   and the TAR inside +data.tar.gz+ must be walked to its end.
#
# A `Gem::Package::StructureError` (or one of its subclasses) is raised with
# the responsible outer member name and byte offsets as soon as a layer is
# inconsistent.  A `Result` is returned only after the whole package has
# been read successfully, so a corrupted package never yields a confirmed
# file list.  All reads use bounded buffers; no member or archive is loaded
# whole.

class Gem::Package::Inspector
  BUFFER_SIZE = 16 * 1024

  ##
  # Description of one outer TAR member of the .gem.

  OuterMember = Struct.new(
    :name,
    :header_offset,
    :data_offset,
    :size,
    :padding_size,
    :bytes_read,
    :gzip,
    :gzip_complete,
    :digests,
    keyword_init: true
  ) do
    def hexdigest(algorithm)
      digests[algorithm]
    end
  end

  ##
  # Description of one file entry inside the inner +data.tar.gz+ archive.

  InnerFile = Struct.new(
    :name,
    :size,
    :mode,
    :typeflag,
    :digests,
    :data_offset,
    keyword_init: true
  )

  ##
  # The confirmed result of inspecting a package.

  Result = Struct.new(
    :spec,
    :metadata,
    :checksums,
    :members,
    :files,
    keyword_init: true
  ) do
    ##
    # Outer member with +name+, or +nil+.

    def member(name)
      members.find {|member| member.name == name }
    end

    ##
    # Confirmed inner file names, in archive order.

    def file_names
      files.map(&:name)
    end

    ##
    # Outer member hexdigests keyed by algorithm and member name.

    def outer_digests
      members.each_with_object(Hash.new {|h, algorithm| h[algorithm] = {} }) do |member, hash|
        member.digests.each do |algorithm, hexdigest|
          hash[algorithm][member.name] = hexdigest
        end
      end
    end
  end

  ##
  # Inspects +source+ (a +Gem::Package::Source+, an IO or a path string) and
  # returns a confirmed +Result+.  Raises a classified
  # +Gem::Package::StructureError+ for malformed packages.

  def self.inspect(source, algorithms: %w[SHA256], load_spec: true)
    new(source, algorithms: algorithms, load_spec: load_spec).inspect
  end

  def initialize(source, algorithms: %w[SHA256], load_spec: true)
    @source = source
    @algorithms = Array(algorithms)
    @load_spec = load_spec
    @current_member = nil
  end

  ##
  # Runs the strict inspection.

  def inspect
    @source = normalize_source

    members = []
    files = []
    metadata = nil
    checksums = nil
    spec = nil

    @source.with_read_io do |io|
      reader = Gem::Package::TarReader.new io, strict: true

      reader.each do |entry|
        member = inspect_outer_member(entry)
        members << member

        case member.name
        when "metadata"
          metadata = read_bounded(entry, 10 * 1024 * 1024)
        when "metadata.gz"
          metadata = inflate_member(entry, member)
          if @load_spec
            Gem.load_yaml
            spec = Gem::Specification.from_yaml(metadata)
          end
        when "checksums.yaml.gz"
          yaml = inflate_member(entry, member)
          Gem.load_yaml
          checksums = Gem::SafeYAML.safe_load(yaml)
        when "data.tar.gz"
          files.concat(inspect_data_archive(entry, member))
        end
      end
    end

    Result.new(
      spec: spec,
      metadata: metadata,
      checksums: checksums,
      members: members,
      files: files
    )
  rescue Gem::Package::StructureError
    raise
  rescue Zlib::GzipFile::Error => e
    raise truncated_gzip_error(e, stage: :gzip)
  rescue EOFError => e
    raise truncated_gzip_error(e, stage: :inner_tar)
  end

  private

  def normalize_source
    case @source
    when Gem::Package::Source then @source
    when String then Gem::Package::FileSource.new(@source)
    else Gem::Package::IOSource.new(@source)
    end
  end

  def source_path
    @source.respond_to?(:path) ? @source.path : nil
  end

  def digest_map
    @algorithms.to_h {|algorithm| [algorithm, Gem::Security.create_digest(algorithm)] }
  end

  def inspect_outer_member(entry)
    header = entry.header
    name = entry.full_name
    @current_member = name

    digesters = digest_map
    buffer = String.new(capacity: BUFFER_SIZE, encoding: Encoding::BINARY)
    bytes_read = 0

    begin
      until entry.eof?
        entry.readpartial(BUFFER_SIZE, buffer)
        bytes_read += buffer.bytesize
        digesters.each_value {|digester| digester << buffer }
      end
    rescue EOFError
      raise Gem::Package::TruncatedMemberError.new(
        "#{outer_member_label(name)} is truncated: header at offset #{entry.data_offset - 512} " \
          "declares #{header.size} data bytes but the stream ended after #{bytes_read}",
        source_path,
        member: name,
        offset: entry.data_offset - 512,
        declared_size: header.size,
        available_size: bytes_read,
        data_offset: entry.data_offset
      )
    end

    if bytes_read != header.size
      raise Gem::Package::TruncatedMemberError.new(
        "#{outer_member_label(name)} boundary mismatch: declared #{header.size} bytes, read #{bytes_read}",
        source_path, member: name, offset: entry.data_offset - 512,
        declared_size: header.size, available_size: bytes_read, data_offset: entry.data_offset
      )
    end

    entry.rewind

    OuterMember.new(
      name: name,
      header_offset: entry.data_offset - 512,
      data_offset: entry.data_offset,
      size: header.size,
      padding_size: entry.padding_size,
      bytes_read: bytes_read,
      gzip: gzip_member?(name),
      gzip_complete: nil,
      digests: digesters.transform_values(&:hexdigest)
    )
  end

  def gzip_member?(name)
    name.end_with?(".gz")
  end

  def outer_member_label(name)
    "outer TAR member #{name.inspect}"
  end

  def inflate_member(entry, member)
    limit = 10 * 1024 * 1024
    output = String.new(encoding: Encoding::BINARY)

    Zlib::GzipReader.wrap(entry, external_encoding: Encoding::BINARY) do |gzio|
      member.gzip_complete = false
      begin
        until (chunk = gzio.read(BUFFER_SIZE)).nil?
          output << chunk
          if output.bytesize > limit
            raise Gem::Package::FormatError,
                  "#{member.name} is too big (over #{limit} bytes)", source_path
          end
        end
      rescue Zlib::GzipFile::Error, EOFError
        raise Gem::Package::TruncatedGzipError.new(
          "gzip stream in #{outer_member_label(member.name)} is not finished " \
            "(unexpected end of compressed data)",
          source_path, member: member.name, offset: member.data_offset, stage: :gzip
        )
      end
      member.gzip_complete = true
    end

    output
  end

  def read_bounded(entry, limit)
    bytes = entry.read(limit + 1)
    return bytes if bytes.nil?
    raise Gem::Package::FormatError, "#{entry.full_name} is too big (over #{limit} bytes)" if bytes.bytesize > limit
    bytes
  end

  def inspect_data_archive(entry, outer_member)
    inner_files = []

    Zlib::GzipReader.wrap(entry) do |gzio|
      tar = Gem::Package::TarReader.new(gzio)

      tar.each do |inner_entry|
        inner_files << inspect_inner_file(inner_entry)
      end

      # Consume the gzip terminator (and any trailing blocks) so a truncated
      # compressed tail is reported as an unfinished gzip stream.
      begin
        IO.copy_stream(gzio, IO::NULL)
      rescue Zlib::GzipFile::Error, EOFError
        raise Gem::Package::TruncatedGzipError.new(
          "gzip stream in outer TAR member \"data.tar.gz\" is not finished " \
            "(missing gzip terminator or truncated compressed tail)",
          source_path, member: "data.tar.gz", offset: outer_member.data_offset, stage: :gzip
        )
      end
      outer_member.gzip_complete = true
    end

    inner_files
  rescue Gem::Package::TruncatedGzipError
    raise
  rescue Zlib::GzipFile::Error => e
    raise Gem::Package::TruncatedGzipError.new(
      "gzip stream in outer TAR member \"data.tar.gz\" is not finished: #{e.message}",
      source_path, member: "data.tar.gz", offset: outer_member.data_offset, stage: :gzip
    )
  rescue EOFError => e
    raise Gem::Package::TruncatedGzipError.new(
      "TAR archive inside outer TAR member \"data.tar.gz\" is truncated: #{e.message}",
      source_path, member: "data.tar.gz", offset: outer_member.data_offset, stage: :inner_tar
    )
  end

  def inspect_inner_file(entry)
    header = entry.header
    digesters = digest_map
    buffer = String.new(capacity: BUFFER_SIZE, encoding: Encoding::BINARY)

    until entry.eof?
      entry.readpartial(BUFFER_SIZE, buffer)
      digesters.each_value {|digester| digester << buffer }
    end

    InnerFile.new(
      name: entry.full_name,
      size: header.size,
      mode: header.mode,
      typeflag: header.typeflag,
      digests: digesters.transform_values(&:hexdigest),
      data_offset: entry.data_offset
    )
  rescue Gem::Package::TruncatedGzipError
    raise
  rescue EOFError
    raise Gem::Package::TruncatedGzipError.new(
      "TAR entry #{entry.full_name.inspect} inside \"data.tar.gz\" is truncated: " \
        "header declares #{header.size} bytes but the archive ended early",
      source_path, member: "data.tar.gz", offset: entry.data_offset, stage: :inner_tar
    )
  end

  def truncated_gzip_error(error, stage:)
    Gem::Package::TruncatedGzipError.new(
      "inner gzip stream is not finished: #{error.message}",
      source_path, member: @current_member, stage: stage
    )
  end
end
