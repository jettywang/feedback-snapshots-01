# frozen_string_literal: true

module Zip
  # Extra field used in shared archives to carry the entry attributes that
  # have been explicitly approved for publication. This is a private
  # rubyzip record (header ID "SA", 0x5341), so it is written alongside,
  # not instead of, the standard format fields.
  #
  # It exists because the standard records can't do the whole job: the
  # central-directory form of the extended-timestamp record (0x5455) only
  # holds the modification time, so it cannot publish an approved access
  # or creation time, and Unix permissions are not carried in any extra
  # field at all. Storing all of the approved values here means both the
  # central-directory and local-header read paths can recover exactly
  # what was approved.
  #
  # The modification, access and creation times are stored as Unix-epoch
  # integers and the permission bits as a bit mask, each preceded by a
  # flag bit saying whether it is present. A value that has not been
  # approved is omitted entirely, so nothing resembling the original
  # extra fields survives in a shared archive.
  class ExtraField::SharedAttributes < ExtraField::Generic # :nodoc:
    HEADER_ID = 'SA'
    register_map

    MTIME_FLAG       = 0b0001
    ATIME_FLAG       = 0b0010
    CTIME_FLAG       = 0b0100
    PERMISSIONS_FLAG = 0b1000

    def initialize(binstr = nil)
      @mtime = nil
      @atime = nil
      @ctime = nil
      @permissions = nil
      @flag = 0
      binstr && merge(binstr)
    end

    attr_reader :mtime, :atime, :ctime, :permissions, :flag

    def mtime=(time)
      @flag = time.nil? ? @flag & ~MTIME_FLAG : @flag | MTIME_FLAG
      @mtime = time
    end

    def atime=(time)
      @flag = time.nil? ? @flag & ~ATIME_FLAG : @flag | ATIME_FLAG
      @atime = time
    end

    def ctime=(time)
      @flag = time.nil? ? @flag & ~CTIME_FLAG : @flag | CTIME_FLAG
      @ctime = time
    end

    def permissions=(permissions)
      @flag = permissions.nil? ? @flag & ~PERMISSIONS_FLAG : @flag | PERMISSIONS_FLAG
      @permissions = permissions
    end

    def merge(binstr)
      return if binstr.empty?

      size, content = initial_parse(binstr)
      return if !size || size <= 0

      @flag = content[0, 1].unpack1('C')
      return if @flag.nil?

      values = content[1..].to_s.unpack('V*')
      # Local headers don't carry the permission bits; only the central
      # directory does. So that a local-header read sees the same values
      # as a central-directory read, a missing trailing value is left as
      # nil rather than shifting the fields.
      @mtime = ::Zip::DOSTime.at(values.shift) if @flag & MTIME_FLAG != 0 && !values.empty?
      @atime = ::Zip::DOSTime.at(values.shift) if @flag & ATIME_FLAG != 0 && !values.empty?
      @ctime = ::Zip::DOSTime.at(values.shift) if @flag & CTIME_FLAG != 0 && !values.empty?
      @permissions = values.shift if @flag & PERMISSIONS_FLAG != 0 && !values.empty?
    end

    def ==(other)
      @flag == other.flag &&
        @mtime == other.mtime &&
        @atime == other.atime &&
        @ctime == other.ctime &&
        @permissions == other.permissions
    end

    def pack_for_local
      pack_for_c_dir
    end

    def pack_for_c_dir
      s = [@flag].pack('C')
      s << [@mtime.to_i].pack('V') if @flag & MTIME_FLAG != 0
      s << [@atime.to_i].pack('V') if @flag & ATIME_FLAG != 0
      s << [@ctime.to_i].pack('V') if @flag & CTIME_FLAG != 0
      s << [@permissions].pack('V') if @flag & PERMISSIONS_FLAG != 0
      s
    end
  end
end
