#!/usr/bin/env ruby
# frozen_string_literal: true

# Offline Mach-O signature evidence indexer.
#
# Walks one or more fat (universal) Mach-O files and emits a JSON evidence
# index that binds every *checkable* slice to the architecture and the exact
# original-file byte offsets of the slice and its code-signature directory.
#
# Offsets stored here are offsets into the on-disk fat file, not offsets into
# the extracted slice. An LC_CODE_SIGNATURE dataoff is relative to the start of
# its slice, so the absolute signature location is:
#
#   signature_file_offset = fat_arch.offset + lc_code_signature.dataoff
#
# A slice that cannot supply the material needed for a conclusion is recorded
# with "checked": false and a reason, and never aborts the other slices.

require "json"
require "digest"
require_relative "../../lib/macho"

module Evidence
  EMBEDDED_SUPERBLOB_MAGIC = MachO::CodeSigning::CSMAGIC_EMBEDDED_SIGNATURE
  CODEDIRECTORY_MAGIC = MachO::CodeSigning::CSMAGIC_CODEDIRECTORY
  ADHOC_FLAG = MachO::CodeSigning::CS_ADHOC

  class Indexer
    def initialize(path)
      @path = path
      @bytes = File.binread(path)
    end

    def build
      header, archs = parse_fat_directory
      {
        "source" => File.basename(@path),
        "source_path" => File.expand_path(@path),
        "file_size" => @bytes.bytesize,
        "sha256" => Digest::SHA256.hexdigest(@bytes),
        "fat_magic" => "0x#{header.magic.to_s(16)}",
        "fat_magic_sym" => MachO::Headers::MH_MAGICS[header.magic],
        "slice_count_declared" => header.nfat_arch,
        "slices" => archs.map { |arch| record_for(arch) },
      }
    rescue MachO::MachOError => e
      {
        "source" => File.basename(@path),
        "source_path" => File.expand_path(@path),
        "file_size" => @bytes.bytesize,
        "sha256" => Digest::SHA256.hexdigest(@bytes),
        "indexable" => false,
        "error" => "#{e.class}: #{e.message}",
        "slices" => [],
      }
    end

    # Parses only the fat header + architecture directory directly from the
    # raw bytes. Slice bodies are deliberately not validated here, so a
    # truncated or corrupt single slice never prevents the other slices from
    # being indexed.
    def parse_fat_directory
      raise MachO::TruncatedFileError if @bytes.bytesize < MachO::Headers::FatHeader.bytesize

      header = MachO::Headers::FatHeader.new_from_bin(:big, @bytes.byteslice(0, MachO::Headers::FatHeader.bytesize))
      raise MachO::MagicError, header.magic unless MachO::Utils.magic?(header.magic)
      raise MachO::MachOBinaryError unless MachO::Utils.fat_magic?(header.magic)
      raise MachO::ZeroArchitectureError if header.nfat_arch.zero?

      arch_class = MachO::Utils.fat_magic32?(header.magic) ? MachO::Headers::FatArch : MachO::Headers::FatArch64
      archs = header.nfat_arch.times.map do |i|
        pos = MachO::Headers::FatHeader.bytesize + (i * arch_class.bytesize)
        raw = @bytes.byteslice(pos, arch_class.bytesize)
        raise MachO::TruncatedFileError if raw.nil? || raw.bytesize < arch_class.bytesize

        arch_class.new_from_bin(:big, raw)
      end
      [header, archs]
    end

    private

    def record_for(arch)
      base = {
        "architecture" => MachO::Headers::CPU_TYPES[arch.cputype] || "cpu_#{arch.cputype}",
        "cputype" => arch.cputype,
        "cpusubtype" => arch.cpusubtype,
        "slice" => slice_anchor(arch),
      }

      slice_bytes = @bytes.byteslice(arch.offset, arch.size)
      if slice_bytes.nil? || slice_bytes.bytesize < arch.size
        return base.merge(
          "checked" => false,
          "signed" => nil,
          "conclusion" => "indeterminate",
          "reason" => "declared slice range [#{arch.offset}, #{arch.offset + arch.size}) exceeds file size #{@bytes.bytesize}",
        )
      end

      macho = MachO::MachOFile.new_from_bin(slice_bytes)
      sig_commands = macho.command(:LC_CODE_SIGNATURE)

      if sig_commands.empty?
        return base.merge(
          "checked" => true,
          "signed" => false,
          "conclusion" => "unsigned",
          "note" => "no LC_CODE_SIGNATURE load command; slice bytes were still anchored",
        )
      end

      if sig_commands.size > 1
        base.merge(
          "checked" => false,
          "signed" => nil,
          "conclusion" => "indeterminate",
          "reason" => "unexpected #{sig_commands.size} LC_CODE_SIGNATURE commands",
        )
      else
        anchor_signature(base, arch, sig_commands.first)
      end
    rescue MachO::MachOError => e
      base.merge(
        "checked" => false,
        "signed" => nil,
        "conclusion" => "indeterminate",
        "reason" => "#{e.class}: #{e.message}",
      )
    end

    def slice_anchor(arch)
      head = @bytes.byteslice(arch.offset, 4)
      {
        "file_offset" => arch.offset,
        "size" => arch.size,
        "align" => arch.align,
        "macho_magic_at_offset" => head.nil? ? nil : "0x#{head.unpack1("N").to_s(16)}",
        "slice_sha256" => Digest::SHA256.hexdigest(@bytes.byteslice(arch.offset, arch.size) || ""),
      }
    end

    def anchor_signature(base, arch, command)
      dataoff = command.dataoff
      datasize = command.datasize
      file_offset = arch.offset + dataoff
      blob = @bytes.byteslice(file_offset, datasize)

      problems = []
      problems << "signature range exceeds file size" if file_offset + datasize > @bytes.bytesize
      problems << "signature bytes are truncated" if blob.nil? || blob.bytesize != datasize

      magic = blob.nil? || blob.bytesize < 4 ? nil : blob.unpack1("N")
      problems << "magic 0x#{magic.to_s(16)} is not an embedded-signature SuperBlob" if magic && magic != EMBEDDED_SUPERBLOB_MAGIC

      if problems.empty?
        superblob = command.superblob
        flags = codedirectory_flags(superblob)
        base.merge(
          "checked" => true,
          "signed" => true,
          "conclusion" => (flags & ADHOC_FLAG).zero? ? "signed" : "adhoc-signed",
          "signature" => {
            "slice_relative_offset" => dataoff,
            "file_offset" => file_offset,
            "size" => datasize,
            "end_file_offset" => file_offset + datasize,
            "superblob_magic" => "0x#{magic.to_s(16)}",
            "blob_count" => superblob.count,
            "codedirectory_flags" => "0x#{flags.to_s(16)}",
            "adhoc" => (flags & ADHOC_FLAG) != 0,
            "sha256" => Digest::SHA256.hexdigest(blob),
          },
        )
      else
        base.merge(
          "checked" => false,
          "signed" => nil,
          "conclusion" => "indeterminate",
          "reason" => problems.join("; "),
          "signature" => {
            "slice_relative_offset" => dataoff,
            "file_offset" => file_offset,
            "size" => datasize,
          },
        )
      end
    end

    def codedirectory_flags(superblob)
      code_directory = superblob.blob(MachO::CodeSigning::CSSLOT_CODEDIRECTORY)
      code_directory.nil? ? 0 : code_directory.flags
    end
  end
end

paths = ARGV.dup
abort "usage: #{$PROGRAM_NAME} FAT_MACHO [FAT_MACHO ...] > report.json" if paths.empty?

report = {
  "schema" => "macho-signature-evidence/v1",
  "generated_at" => Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
  "tool" => "macho_evidence_index.rb (ruby-macho #{MachO::VERSION})",
  "offset_convention" => "all file_offset values are absolute offsets into the source fat file",
  "files" => paths.map { |p| Evidence::Indexer.new(p).build },
}

puts JSON.pretty_generate(report)
