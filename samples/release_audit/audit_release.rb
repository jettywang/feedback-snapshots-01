#!/usr/bin/env ruby
# frozen_string_literal: true

# Offline release audit entry point.
#
# Verifies whether a finished Rubyzip-produced release archive actually
# carries out every caller-declared member disposition (retain / replace /
# remove). Two independent reading entry points are used:
#
#   * the central directory (authoritative name -> entry relationship), and
#   * a sequential scan of local file headers (what a streaming client sees),
#
# plus an optional comparison against the candidate archive to isolate
# changes that only exist there. Naming conventions come entirely from the
# manifest; nothing is inferred from paths.
#
# Usage:
#   ruby audit_release.rb --manifest m.yml --release release.zip \
#     [--candidate candidate.zip] [--format text|json]
#
# Exit status is non-zero when any disposition is not fully implemented or
# when an entry cannot be confirmed (needs verification).

$LOAD_PATH.unshift File.expand_path('../../lib', __dir__)

require 'optparse'
require_relative 'manifest_schema'
require_relative 'auditor'
require_relative 'report'

module ReleaseAudit
  class CLI
    def self.run(argv)
      new(argv).run
    end

    def initialize(argv)
      @options = { format: 'text' }
      parse(argv)
    end

    def run
      manifest = ManifestSchema.load(@options[:manifest])
      findings = Auditor.new(
        manifest,
        release_path: @options[:release],
        candidate_path: @options[:candidate]
      ).audit

      puts render(findings, manifest_path: @options[:manifest])
      Report.all_implemented?(findings) ? 0 : 1
    rescue ManifestSchema::ManifestError => e
      warn "manifest error: #{e.message}"
      2
    rescue Errno::ENOENT => e
      warn "file error: #{e.message}"
      2
    rescue Zip::Error => e
      warn "zip error: #{e.message}"
      2
    end

    private

    def parse(argv)
      parser = OptionParser.new do |opts|
        opts.banner = 'Usage: audit_release.rb -m manifest.yml ' \
                      '-r release.zip [-c candidate.zip] [-f text|json]'
        opts.on('-m', '--manifest PATH', 'disposition manifest (YAML)') do |v|
          @options[:manifest] = v
        end
        opts.on('-r', '--release PATH', 'finished release archive to audit') do |v|
          @options[:release] = v
        end
        opts.on('-c', '--candidate PATH', 'optional candidate archive') do |v|
          @options[:candidate] = v
        end
        opts.on('-f', '--format FORMAT', %w[text json], 'output format (default: text)') do |v|
          @options[:format] = v
        end
        opts.on('-h', '--help') { puts opts; exit 0 }
      end
      parser.parse(argv)

      missing = %i[manifest release].select { |k| @options[k].nil? }
      return if missing.empty?

      warn "missing required option(s): #{missing.join(', ')}"
      warn parser
      exit 2
    end

    def render(findings, manifest_path:)
      kwargs = {
        release_path: @options[:release],
        candidate_path: @options[:candidate],
        manifest_path: manifest_path
      }
      if @options[:format] == 'json'
        Report.to_json(findings, **kwargs)
      else
        Report.to_text(findings, **kwargs)
      end
    end
  end
end

exit ReleaseAudit::CLI.run(ARGV)
