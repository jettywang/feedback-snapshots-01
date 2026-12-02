#!/usr/bin/env ruby
# frozen_string_literal: true

# Offline verifier: given an evidence report, re-reads the source files at the
# exact offsets recorded in the report and confirms every checked anchor still
# points at the same bytes. Indeterminate records are reported, not failed.
require "json"
require "digest"

report_path = ARGV.fetch(0) { abort "usage: #{$PROGRAM_NAME} REPORT.json" }
report = JSON.parse(File.read(report_path))
failures = 0
checked = 0
indeterminate = 0

report.fetch("files").each do |entry|
  path = entry.fetch("source_path")
  bytes = File.binread(path)
  puts "#{entry.fetch("source")}  (sha256 #{entry.fetch("sha256")[0, 12]}…)"

  if entry["indexable"] == false
    puts "  ! not indexable: #{entry["error"]}"
    indeterminate += 1
    next
  end

  entry.fetch("slices").each do |sl|
    anchor = sl.fetch("slice")
    slice_bytes = bytes.byteslice(anchor["file_offset"], anchor["size"])
    slice_hash = slice_bytes && Digest::SHA256.hexdigest(slice_bytes)
    slice_ok = slice_hash == anchor["slice_sha256"]
    failures += 1 unless slice_ok
    checked += 1
    puts "  - #{sl.fetch("architecture")} @#{anchor["file_offset"]} " \
         "slice_hash=#{slice_ok ? "OK" : "MISMATCH"} [#{sl.fetch("conclusion")}]"

    sig = sl["signature"]
    next unless sig && sl.fetch("checked")

    sig_bytes = bytes.byteslice(sig["file_offset"], sig["size"])
    sig_hash = sig_bytes && Digest::SHA256.hexdigest(sig_bytes)
    magic_ok = sig_bytes && sig_bytes.bytesize >= 4 && sig_bytes.unpack1("N") == 0xfade0cc0
    sig_ok = sig_hash == sig["sha256"] && magic_ok
    failures += 1 unless sig_ok
    puts "      signature @#{sig["file_offset"]} magic=#{magic_ok ? "OK" : "BAD"} " \
         "hash=#{sig_hash == sig["sha256"] ? "OK" : "MISMATCH"}"
  end

  indeterminate += entry.fetch("slices").count { |sl| sl.fetch("checked") == false }
end

puts "\nanchors checked: #{checked}, indeterminate records: #{indeterminate}, failures: #{failures}"
exit(failures.zero? ? 0 : 1)
