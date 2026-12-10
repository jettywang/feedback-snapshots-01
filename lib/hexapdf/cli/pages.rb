# frozen_string_literal: true

require 'json'
require 'hexapdf/cli/command'

module HexaPDF
  module CLI

    # Shows the advertised page count of a PDF file and verifies that every page-tree slot
    # corresponds to a readable page object.
    #
    # The command first prints the page count (the value of the root page tree's /Count) and
    # then lists the verified pages in document order together with their object identity and
    # the revision that supplied them. If the page tree is damaged, diagnostics are written to
    # stderr that identify the responsible revision and logical page range; the exit status is
    # non-zero and no old-revision page is used to fill a missing slot.
    #
    # Use --json to get the audit result as machine-readable JSON.
    class Pages < Command

      def initialize #:nodoc:
        super('pages', takes_commands: false)
        short_desc("Verify and list the page tree")
        long_desc(<<~EOF)
          Prints the number of pages advertised by the page tree and verifies the boundary
          between the advertised /Count range and the actually readable page content.

          Every listed page is backed by a readable page object. References that are legitimately
          inherited from an older incremental-update revision (unchanged/shared page-tree nodes)
          are accepted and annotated with their source revision. A missing, free, unreadable or
          invalid kid produces a diagnostic naming its own revision and logical page range.

          The exit status is 1 if the page tree is not fully verifiable.
        EOF
        options.on('--json', 'Output the page-tree audit as JSON') do |json|
          @json = json
        end
        options.on('--summaries', 'Include the extracted text summary of each page') do |summaries|
          @summaries = summaries
        end
        @json = false
        @summaries = false
      end

      def execute(file) #:nodoc:
        HexaPDF::Document.open(file, **pdf_options(nil)) do |doc|
          audit = doc.pages.audit

          if @json
            puts JSON.generate(render_json(audit))
          else
            puts "Pages: #{audit.declared_count}"
            audit.pages.each do |entry|
              revision = entry.revision_index ? " revision=#{entry.revision_index + 1}" : ''
              offset = entry.xref_offset ? " xref_offset=#{entry.xref_offset}" : ''
              line = "  #{(entry.index + 1).to_s.rjust(4)}. object=(#{entry.oid},#{entry.gen})" \
                     "#{revision}#{offset}"
              if @summaries
                summary = entry.page.extract_text.to_s.gsub(/\s+/, ' ').strip
                line << "  #{summary[0, 100]}"
              end
              puts line
            end
            audit.errors.each {|error| $stderr.puts("Page tree error: #{error.message}") }
          end

          exit(1) unless audit.healthy?
        end
      end

      private

      def render_json(audit)
        {
          'declared_count' => audit.declared_count,
          'verified_count' => audit.pages.size,
          'healthy' => audit.healthy?,
          'pages' => audit.pages.map do |entry|
            {
              'index' => entry.index,
              'number' => entry.index + 1,
              'oid' => entry.oid,
              'gen' => entry.gen,
              'revision_index' => entry.revision_index,
              'revision_number' => entry.revision_index && entry.revision_index + 1,
              'xref_offset' => entry.xref_offset,
              'summary' => @summaries ? entry.page.extract_text.to_s.gsub(/\s+/, ' ').strip : nil
            }
          end,
          'errors' => audit.errors.map do |error|
            {
              'reason' => error.reason.to_s,
              'message' => error.message,
              'revision_index' => error.revision_index,
              'revision_number' => error.revision_index && error.revision_index + 1,
              'xref_offset' => error.xref_offset,
              'node' => error.node && [error.node.oid, error.node.gen],
              'kid_reference' => error.kid_reference &&
                [error.kid_reference.oid, error.kid_reference.gen],
              'page_index' => error.page_index,
              'page_range' => error.page_range,
              'load_error' => error.load_error&.message
            }
          end
        }
      end

    end

  end
end
