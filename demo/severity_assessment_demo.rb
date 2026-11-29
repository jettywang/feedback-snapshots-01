#!/usr/bin/env ruby
#
# Demonstrates manual severity assessments and the severity gate.
#
# Builds a throw-away advisory database and Gemfile.lock in a temp directory,
# then runs three scans of the same local library. Across the scans both the
# assessment validity window and the set of CVSS scores supplied by the
# advisory change, so the selected severity and the gate outcome differ.
#
$LOAD_PATH.unshift(File.expand_path('../lib',__dir__))

require 'bundler/audit/scanner'
require 'tmpdir'
require 'fileutils'

ADVISORY_TEMPLATE = <<~YAML
  ---
  gem: acme
  cve: 2024-0001
  url: https://example.com/acme
  title: ACME demo advisory
  date: 2024-01-01
  description: |
    Demo advisory used to exercise severity selection.
  %<cvss>s
  patched_versions:
    - ">= 2.0.0"
YAML

LOCKFILE = <<~LOCK
  GEM
    remote: https://rubygems.org/
    specs:
      acme (1.0.0)

  PLATFORMS
    ruby

  DEPENDENCIES
    acme

  BUNDLED WITH
     2.2.0
LOCK

def write_advisory(path,cvss_lines)
  File.write(path, format(ADVISORY_TEMPLATE, cvss: cvss_lines))
end

def build_db(root,cvss_lines)
  db = File.join(root,'db')
  FileUtils.mkdir_p(File.join(db,'gems','acme'))
  write_advisory(File.join(db,'gems','acme','CVE-2024-0001.yml'),cvss_lines)
  db
end

def build_bundle(root,assessments)
  bundle = File.join(root,'bundle')
  FileUtils.mkdir_p(bundle)
  File.write(File.join(bundle,'Gemfile.lock'),LOCKFILE)
  File.write(File.join(bundle,'.bundler-audit.yml'),assessments)
  bundle
end

def levels(labels)
  labels.map { |l| l.to_s.capitalize }.join(' > ')
end

SCENARIOS = [
  {
    name: 'Scan 1 - assessment in effect; CVSS v2+v3+v4 supplied',
    cvss: "cvss_v2: 10.0\ncvss_v3: 9.8\ncvss_v4: 9.9",
    assessments: <<~YAML,
      ---
      assessments:
        - advisory: CVE-2024-0001
          severity: low
          assessed_at: 2026-01-01
          expires_at: 2026-12-31
          source: 整改组
    YAML
    at: Time.utc(2026,6,1),
    threshold: :high
  },
  {
    name: 'Scan 2 - assessment expired; only CVSS v3 supplied',
    cvss: "cvss_v3: 9.8",
    assessments: <<~YAML,
      ---
      assessments:
        - advisory: CVE-2024-0001
          severity: low
          assessed_at: 2025-01-01
          expires_at: 2025-12-31
          source: 整改组
    YAML
    at: Time.utc(2026,6,1),
    threshold: :high
  },
  {
    name: 'Scan 3 - no assessment; only CVSS v2 supplied',
    cvss: "cvss_v2: 7.5",
    assessments: "---\nassessments: []\n",
    at: Time.utc(2026,6,1),
    threshold: :medium
  }
]

Dir.mktmpdir('bundler-audit-demo') do |root|
  SCENARIOS.each do |scenario|
    db      = build_db(root,scenario[:cvss])
    bundle  = build_bundle(root,scenario[:assessments])

    scanner = Bundler::Audit::Scanner.new(
                bundle,'Gemfile.lock',
                Bundler::Audit::Database.new(db),
                '.bundler-audit.yml',
                now: scenario[:at]
              )
    report  = scanner.report(severity_threshold: scenario[:threshold])
    result  = report.unpatched_gems.first
    sev     = result.severity

    raw = if sev.available_cvss.empty?
            'none'
          else
            sev.available_cvss.sort.map { |v,s| "v#{v}=#{format('%.1f',s)}" }.join(', ')
          end

    adopted = if sev.manual?
                "manual assessment = #{sev.level}"
              elsif sev.cvss?
                "CVSS v#{sev.cvss_version} #{format('%.1f',sev.cvss_score)} -> #{sev.level}"
              else
                "no evidence -> default #{result.severity_level}"
              end

    puts "=== #{scenario[:name]} ==="
    puts "  gem:               #{result.gem.name} (#{result.gem.version})"
    puts "  advisory:          #{result.advisory.id}"
    puts "  raw CVSS scores:   #{raw}"
    puts "  adopted severity:  #{adopted}"
    puts "  selection source:  #{sev.source} - #{sev.source_description}"
    puts "  gate threshold:    #{scenario[:threshold]}"
    puts "  gate result:       #{report.gate_passed? ? 'PASS' : 'FAIL'} " \
         "(finding severity #{result.severity_level})"
    puts
  end
end
