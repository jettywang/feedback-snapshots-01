#!/usr/bin/env ruby
# frozen_string_literal: true

# Builds the offline-update drill archives used to exercise audit_release.rb.
#
# Scenario coverage requested by the release checklist:
#   * two small members spelling the same logical name
#     (conf/routing.conf and config/routing.conf),
#   * one distinct member genuinely allowed to share content
#     (notice.txt and META-INF/notice.txt with identical bytes),
#   * one ordinary update (app/payload.bin),
#   * one removed legacy member (legacy/route.old),
#   * a simulated failed commit: the finished file keeps a stale local header
#     for the removed member while its central directory no longer lists it.
#
# Outputs (in --out dir): old.zip, candidate.zip, release-good.zip,
# release-faulty.zip and the manifest copied alongside.

$LOAD_PATH.unshift File.expand_path('../../lib', __dir__)

require 'fileutils'
require 'optparse'
require 'zip'
require_relative 'manifest_schema'

module ReleaseAudit
  class DrillBuilder
    EOCD_SIG = [Zip::CentralDirectory::END_OF_CD_SIG].freeze
    CDIR_SIG = [Zip::CENTRAL_DIRECTORY_ENTRY_SIGNATURE].freeze

    def initialize(out_dir)
      @out_dir = out_dir
    end

    def build
      FileUtils.mkdir_p(@out_dir)
      build_old_archive
      build_candidate_archive
      build_good_release
      build_faulty_release
      build_candidate_only_release
      build_undeclared_release
      @out_dir
    end

    private

    # The archive already installed at the client: both historical spellings
    # of the routing config coexist, plus the legacy member to remove.
    def build_old_archive
      Zip.allow_duplicate_entry_names = true
      Zip::File.open(path('old.zip'), create: true) do |zf|
        zf.get_output_stream('conf/routing.conf') { |f| f.write "routing-v1\n" }
        zf.get_output_stream('config/routing.conf') { |f| f.write "routing-v1\n" }
        zf.get_output_stream('app/payload.bin') { |f| f.write 'payload-v1' }
        write_shared_notice(zf)
        zf.get_output_stream('legacy/route.old') { |f| f.write 'OLD-ROUTE' }
      end
    ensure
      Zip.allow_duplicate_entry_names = false
    end

    # What the updater produced in its working/candidate archive: one routing
    # spelling replaced, payload updated, shared notice retained, legacy gone.
    def build_candidate_archive
      Zip::File.open(path('candidate.zip'), create: true) do |zf|
        zf.get_output_stream('config/routing.conf') { |f| f.write "routing-v2\n" }
        zf.get_output_stream('app/payload.bin') { |f| f.write "payload-v2\n" }
        write_shared_notice(zf)
      end
    end

    # A fully committed, well-formed release: local headers and central
    # directory agree.
    def build_good_release
      FileUtils.cp(path('candidate.zip'), path('release-good.zip'))
    end

    # A release that dropped one of the candidate's changes entirely: the
    # payload member exists in the candidate but is missing from this
    # release. Demonstrates the candidate-only change check.
    def build_candidate_only_release
      Zip::File.open(path('release-candidate-only.zip'), create: true) do |zf|
        zf.get_output_stream('config/routing.conf') { |f| f.write "routing-v2\n" }
        write_shared_notice(zf)
      end
    end

    # A well-formed release that also carries a member the manifest never
    # declares. The verifier has no basis to judge it and must flag it for
    # manual verification rather than assume a disposition.
    def build_undeclared_release
      Zip::File.open(path('release-undeclared.zip'), create: true) do |zf|
        zf.get_output_stream('config/routing.conf') { |f| f.write "routing-v2\n" }
        zf.get_output_stream('app/payload.bin') { |f| f.write "payload-v2\n" }
        write_shared_notice(zf)
        zf.get_output_stream('untracked/extra.bin') { |f| f.write 'who-put-this-here' }
      end
    end

    # Simulates a commit that rewrote the central directory but left the old
    # local entries in the byte stream. The central directory claims the
    # legacy member is gone; a sequential client still reads it.
    #
    # The candidate's local headers are shifted by the size of the stale
    # prefix, so every central-directory record is re-pointed at its own
    # local header. Only the removed legacy member has no central-directory
    # record, leaving it reachable solely through the sequential view.
    def build_faulty_release
      old = File.binread(path('old.zip'))
      candidate = File.binread(path('candidate.zip'))

      old_locals, = split_local_vs_cdir(old)
      new_locals, new_cdir, new_eocd = split_local_vs_cdir(candidate)
      shift = old_locals.bytesize

      local_blob = old_locals + new_locals
      shifted_cdir = shift_cdir_offsets(new_cdir, shift)
      patched_eocd = patch_cdir_offset(new_eocd, local_blob.bytesize)

      File.binwrite(path('release-faulty.zip'),
                    local_blob + shifted_cdir + patched_eocd)
    end

    CDIR_STATIC_HEADER = Zip::CDIR_ENTRY_STATIC_HEADER_LENGTH
    CDIR_NAME_LEN_POS = 28
    CDIR_EXTRA_LEN_POS = 30
    CDIR_COMMENT_LEN_POS = 32
    CDIR_LOCAL_OFFSET_POS = 42

    # Adds +shift+ to the relative local-header offset stored in every central
    # directory record.
    def shift_cdir_offsets(cdir, shift)
      bytes = cdir.dup
      pos = 0
      sig = CDIR_SIG.pack('V')
      while (at = bytes.index(sig, pos))
        name_len = bytes[at + CDIR_NAME_LEN_POS, 2].unpack1('v')
        extra_len = bytes[at + CDIR_EXTRA_LEN_POS, 2].unpack1('v')
        comment_len = bytes[at + CDIR_COMMENT_LEN_POS, 2].unpack1('v')

        current = bytes[at + CDIR_LOCAL_OFFSET_POS, 4].unpack1('V')
        bytes[at + CDIR_LOCAL_OFFSET_POS, 4] = [current + shift].pack('V')

        pos = at + CDIR_STATIC_HEADER + name_len + extra_len + comment_len
      end
      bytes
    end

    def write_shared_notice(zf)
      notice = "shared notice\n"
      zf.get_output_stream('notice.txt') { |f| f.write notice }
      zf.get_output_stream('META-INF/notice.txt') { |f| f.write notice }
    end

    def split_local_vs_cdir(bytes)
      cdir_at = bytes.index(CDIR_SIG.pack('V'))
      eocd_at = bytes.rindex(EOCD_SIG.pack('V'))
      [bytes[0...cdir_at], bytes[cdir_at...eocd_at], bytes[eocd_at..]]
    end

    # EOCD static header: the central-directory offset is the uint32 at byte 16.
    def patch_cdir_offset(eocd, offset)
      patched = eocd.dup
      patched[16, 4] = [offset].pack('V')
      patched
    end

    def path(name)
      File.join(@out_dir, name)
    end
  end
end

if $PROGRAM_NAME == __FILE__
  options = { out: File.join(Dir.pwd, 'drill-output') }
  OptionParser.new do |opts|
    opts.on('--out DIR', 'output directory') { |v| options[:out] = v }
  end.parse(ARGV)

  dir = ReleaseAudit::DrillBuilder.new(options[:out]).build
  puts "drill archives written to #{dir}"
end
