# frozen_string_literal: true

require_relative 'event_model'
require_relative 'reconciler'

module LogrageReconciliation
  # Schema-on-read pipeline: nothing in the archive is rewritten. Every spool
  # file is read in arrival order, parsed, and handed to the reconciler.
  class Pipeline
    def self.run(spool_directory)
      new(spool_directory).run
    end

    def initialize(spool_directory)
      @spool_directory = spool_directory
    end

    def run
      results = read_spool
      Reconciler.reconcile(results)
    end

    private

    def read_spool
      results = []
      receipt_order = 0
      spool_files.sort.each do |path|
        source_app = File.basename(path, '.log')
        File.foreach(path).with_index(1) do |raw, line_number|
          trimmed = raw.chomp
          next if trimmed.strip.empty?

          results << LogLineReader.read(
            source_app: source_app,
            file: path,
            line_number: line_number,
            raw: trimmed,
            receipt_order: receipt_order
          )
          receipt_order += 1
        end
      end
      results
    end

    def spool_files
      Dir.glob(File.join(@spool_directory, '*.log')).sort
    end
  end
end
