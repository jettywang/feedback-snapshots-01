# -*- encoding: utf-8; frozen_string_literal: true

require 'test_helper'
require 'hexapdf/document'
require 'hexapdf/type/page_tree_node'
require 'open3'
require 'tmpdir'
require 'json'

describe HexaPDF::Type::PageTreeNode do

  # Minimal hand-crafted multi-revision PDF builder. It allows precise control over xref
  # subsections and corrupted child entries, which is needed to reproduce incremental-update
  # page-tree fault scenarios that cannot be generated through the high-level API.
  class RawPageTreePdf
    HEADER = "%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".b

    Entry = Struct.new(:type, :gen, :pos)

    def initialize
      @buf = HEADER.dup
      @objects = {}
      @last_xref = nil
    end

    attr_reader :objects

    def bytesize
      @buf.bytesize
    end

    def add_object(oid, body, gen: 0)
      offset = @buf.bytesize
      @buf << "#{oid} #{gen} obj\n".b << body.b << "\nendobj\n".b
      @objects[oid] = [offset, gen]
      offset
    end

    def add_dict(oid, dict, gen: 0)
      add_object(oid, dict, gen: gen)
    end

    def add_stream(oid, dict_extra, data, gen: 0)
      data = data.b
      dict = "<< /Length #{data.bytesize} #{dict_extra} >>"
      body = +"#{dict}\nstream\n".b
      body << data
      body << "\nendstream"
      add_object(oid, body, gen: gen)
    end

    def add_text_page(oid, parent, content_oid, marker, font_oid = 9)
      add_stream(content_oid, '', "BT /F1 18 Tf 40 100 Td (#{marker}) Tj ET")
      add_dict(oid, "<< /Type /Page /Parent #{parent} 0 R /MediaBox [0 0 300 200] " \
                    "/Resources << /Font << /F1 #{font_oid} 0 R >> >> " \
                    "/Contents #{content_oid} 0 R >>")
    end

    def add_font(oid = 9)
      add_dict(oid, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>')
    end

    # subsections: array of [start_oid, hash oid => Entry]
    def emit_xref(subsections)
      offset = @buf.bytesize
      @buf << "xref\n".b
      subsections.each do |start_oid, entries|
        max_oid = entries.keys.max || start_oid
        @buf << "#{start_oid} #{max_oid - start_oid + 1}\n".b
        (start_oid..max_oid).each do |oid|
          entry = entries[oid]
          if entry&.type == 'n'
            @buf << ("%010d %05d n \n" % [entry.pos, entry.gen]).b
          else
            gen = entry&.gen || 0
            @buf << ("%010d %05d f \n" % [0, gen]).b
          end
        end
      end
      @last_xref = offset
      offset
    end

    def finish_trailer(size, root_ref, prev: nil)
      trailer = "<< /Size #{size} /Root #{root_ref} "
      trailer << "/Prev #{prev} " if prev
      @buf << "trailer\n".b << "#{trailer}>>\n".b
      @buf << "startxref\n#{@last_xref}\n%%EOF\n".b
    end

    def write(path)
      File.binwrite(path, @buf)
      path
    end

    def page_tree_dict(count, kids)
      "<< /Type /Pages /Count #{count} /Kids [#{kids.map {|oid| "#{oid} 0 R" }.join(' ')}] >>"
    end
  end

  let(:tmpdir) { Dir.mktmpdir('hexapdf-page-tree') }
  after { FileUtils.remove_entry(tmpdir) }

  def summary(page)
    page.extract_text.to_s.gsub(/\s+/, ' ').strip
  end

  # Revision 1 has three old pages (oids 3,4,5). Revision 2 redefines the root node (oid 2)
  # with three slots [new-10, shared-old-4, new-12]; oid 4 is unchanged and only exists in the
  # old xref, which is the legal shared-node case.
  def build_healthy_shared_pdf(path)
    pdf = RawPageTreePdf.new
    catalog_off = pdf.add_dict(1, '<< /Type /Catalog /Pages 2 0 R >>')
    root1_off = pdf.add_dict(2, pdf.page_tree_dict(3, [3, 4, 5]))
    [3, 4, 5].each_with_index do |oid, index|
      pdf.add_text_page(oid, 2, 6 + index, "OLD-REV1-PAGE-#{index + 1}")
    end
    pdf.add_font
    xref1 = pdf.emit_xref([[0, { 0 => RawPageTreePdf::Entry.new('f', 65535, 0) }],
                           [1, { 1 => RawPageTreePdf::Entry.new('n', 0, catalog_off),
                                 2 => RawPageTreePdf::Entry.new('n', 0, root1_off),
                                 3 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[3][0]),
                                 4 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[4][0]),
                                 5 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[5][0]),
                                 6 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[6][0]),
                                 7 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[7][0]),
                                 8 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[8][0]),
                                 9 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[9][0]) }]])
    pdf.finish_trailer(10, '1 0 R')

    root2_off = pdf.add_dict(2, pdf.page_tree_dict(3, [10, 4, 12]))
    pdf.add_text_page(10, 2, 13, 'NEW-REV2-PAGE-A')
    pdf.add_text_page(12, 2, 14, 'NEW-REV2-PAGE-C')
    xref2 = pdf.emit_xref([[2, { 2 => RawPageTreePdf::Entry.new('n', 0, root2_off) }],
                           [10, { 10 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[10][0]),
                                  12 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[12][0]),
                                  13 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[13][0]),
                                  14 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[14][0]) }]])
    pdf.finish_trailer(15, '1 0 R', prev: xref1)
    [pdf.write(path), xref1, xref2]
  end

  # Revision 2 claims oid 4 (the shared slot) with an xref entry pointing at garbage bytes.
  # The old revision still contains a readable object 4 with old content; without the boundary
  # check the parser's reconstruction fallback would silently deliver that old page at slot 1.
  def build_corrupt_claimed_pdf(path)
    pdf = RawPageTreePdf.new
    catalog_off = pdf.add_dict(1, '<< /Type /Catalog /Pages 2 0 R >>')
    root1_off = pdf.add_dict(2, pdf.page_tree_dict(3, [3, 4, 5]))
    [3, 4, 5].each_with_index do |oid, index|
      pdf.add_text_page(oid, 2, 6 + index, "OLD-REV1-PAGE-#{index + 1}")
    end
    pdf.add_font
    xref1 = pdf.emit_xref([[0, { 0 => RawPageTreePdf::Entry.new('f', 65535, 0) }],
                           [1, { 1 => RawPageTreePdf::Entry.new('n', 0, catalog_off),
                                 2 => RawPageTreePdf::Entry.new('n', 0, root1_off),
                                 3 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[3][0]),
                                 4 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[4][0]),
                                 5 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[5][0]),
                                 6 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[6][0]),
                                 7 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[7][0]),
                                 8 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[8][0]),
                                 9 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[9][0]) }]])
    pdf.finish_trailer(10, '1 0 R')

    root2_off = pdf.add_dict(2, pdf.page_tree_dict(3, [10, 4, 12]))
    pdf.add_text_page(10, 2, 13, 'NEW-REV2-PAGE-A')
    garbage_off = pdf.bytesize
    pdf.instance_variable_get(:@buf) << "@@CORRUPT-CHILD-BYTES@@\n".b * 4
    pdf.add_text_page(12, 2, 14, 'NEW-REV2-PAGE-C')
    xref2 = pdf.emit_xref([[2, { 2 => RawPageTreePdf::Entry.new('n', 0, root2_off) }],
                           [4, { 4 => RawPageTreePdf::Entry.new('n', 0, garbage_off) }],
                           [10, { 10 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[10][0]),
                                  12 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[12][0]),
                                  13 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[13][0]),
                                  14 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[14][0]) }]])
    pdf.finish_trailer(15, '1 0 R', prev: xref1)
    [pdf.write(path), xref1, xref2, garbage_off]
  end

  # The newest revision explicitly marks the slot object oid 4 as free while the older
  # revision still has a live object with the same number.
  def build_freed_kid_pdf(path)
    pdf = RawPageTreePdf.new
    catalog_off = pdf.add_dict(1, '<< /Type /Catalog /Pages 2 0 R >>')
    root1_off = pdf.add_dict(2, pdf.page_tree_dict(3, [3, 4, 5]))
    [3, 4, 5].each_with_index do |oid, index|
      pdf.add_text_page(oid, 2, 6 + index, "OLD-REV1-PAGE-#{index + 1}")
    end
    pdf.add_font
    xref1 = pdf.emit_xref([[0, { 0 => RawPageTreePdf::Entry.new('f', 65535, 0) }],
                           [1, { 1 => RawPageTreePdf::Entry.new('n', 0, catalog_off),
                                 2 => RawPageTreePdf::Entry.new('n', 0, root1_off),
                                 3 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[3][0]),
                                 4 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[4][0]),
                                 5 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[5][0]),
                                 6 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[6][0]),
                                 7 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[7][0]),
                                 8 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[8][0]),
                                 9 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[9][0]) }]])
    pdf.finish_trailer(10, '1 0 R')

    root2_off = pdf.add_dict(2, pdf.page_tree_dict(3, [10, 4, 12]))
    pdf.add_text_page(10, 2, 13, 'NEW-REV2-PAGE-A')
    pdf.add_text_page(12, 2, 14, 'NEW-REV2-PAGE-C')
    xref2 = pdf.emit_xref([[2, { 2 => RawPageTreePdf::Entry.new('n', 0, root2_off) }],
                           [4, { 4 => RawPageTreePdf::Entry.new('f', 0) }],
                           [10, { 10 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[10][0]),
                                  12 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[12][0]),
                                  13 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[13][0]),
                                  14 => RawPageTreePdf::Entry.new('n', 0, pdf.objects[14][0]) }]])
    pdf.finish_trailer(15, '1 0 R', prev: xref1)
    [pdf.write(path), xref1, xref2]
  end

  describe "healthy incremental update with shared unchanged nodes" do
    it "keeps cross-revision shared pages usable and gives identical forward/reverse summaries" do
      path = File.join(tmpdir, 'shared.pdf')
      _, xref1, xref2 = build_healthy_shared_pdf(path)

      doc = HexaPDF::Document.open(path)
      assert_equal(2, doc.revisions.all.size)
      assert_equal(xref2, doc.revisions.all[1].xref_offset)
      assert_equal(xref1, doc.revisions.all[0].xref_offset)
      assert_equal(3, doc.pages.count)

      forward = (0...doc.pages.count).map {|i| summary(doc.pages[i]) }
      reverse = (doc.pages.count - 1).downto(0).map {|i| summary(doc.pages[i]) }
      assert_equal(['NEW-REV2-PAGE-A', 'OLD-REV1-PAGE-2', 'NEW-REV2-PAGE-C'], forward)
      assert_equal(forward.reverse, reverse)

      audit = doc.pages.audit
      assert(audit.healthy?)
      assert_equal(3, audit.pages.size)
      assert_equal([0, 1, 2], audit.pages.map(&:index))
      assert_equal([1, 0, 1], audit.pages.map(&:revision_index))
      assert_equal(4, audit.pages[1].oid)
      assert_equal(xref1, audit.pages[1].xref_offset)
      assert_equal(xref2, audit.pages[0].xref_offset)
      assert_equal(3, doc.pages.verified.size)
      assert_equal(3, doc.pages.each_verified.to_a.size)
      assert_equal(forward, doc.pages.map {|page| summary(page) })

      # A fresh document traversed only in reverse must yield the same ordered summaries.
      reverse_doc = HexaPDF::Document.open(path)
      reverse_only = 2.downto(0).map {|i| summary(reverse_doc.pages[i]) }
      assert_equal(forward.reverse, reverse_only)
    end
  end

  describe "corrupt page tree with an unreadable current-revision child" do
    it "reports the revision and range and never substitutes the old same-number page" do
      path = File.join(tmpdir, 'corrupt-claimed.pdf')
      _, _xref1, xref2, garbage_off = build_corrupt_claimed_pdf(path)

      doc = HexaPDF::Document.open(path)
      assert_equal(3, doc.pages.count, "the advertised /Count stays normal")

      audit = doc.pages.audit
      refute(audit.healthy?)
      assert_equal(3, audit.declared_count)
      assert_equal([0, 2], audit.pages.map(&:index))
      assert_equal([10, 12], audit.pages.map(&:oid))
      assert(audit.errors.any? {|e| e.reason == :unreadable_object })
      error = audit.errors.find {|e| e.reason == :unreadable_object }
      assert_equal(1, error.revision_index)
      assert_equal(xref2, error.xref_offset)
      assert_equal(xref2, error.revision.xref_offset)
      assert_equal(1, error.page_index)
      assert_equal([1, 1], error.page_range)
      assert_equal(4, error.kid_reference.oid)
      assert_kind_of(HexaPDF::MalformedPDFError, error.load_error)
      assert_match(/#{garbage_off}/, error.load_error.message)

      raised = assert_raises(HexaPDF::PageTreeError) { doc.pages[1] }
      assert_equal(:unreadable_object, raised.reason)
      assert_equal(1, raised.revision_index)
      assert_equal(xref2, raised.xref_offset)
      assert_equal(1, raised.page_index)
      assert_equal([1, 1], raised.page_range)
      assert_equal(4, raised.kid_reference.oid)
      assert_match(/revision 2/, raised.message)
      assert_match(/xref offset #{xref2}/, raised.message)
      assert_match(/page index 1|logical page index 1/, raised.message)

      assert_raises(HexaPDF::PageTreeError) { doc.pages.each.to_a }
      assert_equal('NEW-REV2-PAGE-A', summary(doc.pages[0]))

      # Reverse-first access on a fresh document diagnoses the same slot deterministically.
      reverse_doc = HexaPDF::Document.open(path)
      reverse_error = assert_raises(HexaPDF::PageTreeError) { reverse_doc.pages[2] }
      assert_equal(:unreadable_object, reverse_error.reason)
      assert_equal(1, reverse_error.page_index)
      assert_equal(1, reverse_error.revision_index)
    end
  end

  describe "corrupt page tree with a freed current-revision child" do
    it "does not fall back to the live older object with the same number" do
      path = File.join(tmpdir, 'freed-kid.pdf')
      _, _xref1, xref2 = build_freed_kid_pdf(path)

      doc = HexaPDF::Document.open(path)
      assert_equal(3, doc.pages.count)
      error = assert_raises(HexaPDF::PageTreeError) { doc.pages[1] }
      assert_equal(:free_object, error.reason)
      assert_equal(1, error.revision_index)
      assert_equal(xref2, error.xref_offset)
      assert_equal(1, error.page_index)
      assert_equal(4, error.kid_reference.oid)
      assert_match(/marked free in revision 2/, error.message)

      audit = doc.pages.audit
      assert(audit.errors.any? {|e| e.reason == :free_object })
      assert_equal([0, 2], audit.pages.map(&:index))
      refute(audit.pages.any? {|entry| entry.oid == 4 && entry.revision_index == 0 })
    end
  end

  describe "in-memory multilevel page tree" do
    it "keeps the strict traversal and audit consistent with the advertised count" do
      doc = HexaPDF::Document.new
      root = doc.catalog[:Pages] = doc.add({Type: :Pages})
      pages = Array.new(4) { doc.add({Type: :Page}) }
      kid = doc.add({Type: :Pages, Parent: root})
      kid.add_page(pages[0])
      kid.add_page(pages[1])
      kid.add_page(pages[2])
      root[:Kids] << kid << pages[3]
      root[:Count] = 4

      assert_equal(pages[0], root.page(0))
      assert_equal(pages[3], root.page(3))
      assert_nil(root.page(20))
      assert_equal(pages, root.each_page.to_a)
      audit = root.audit_page_tree
      assert(audit.healthy?)
      assert_equal([0, 1, 2, 3], audit.pages.map(&:index))
      assert_equal(pages, root.verified_pages)
    end
  end

  describe "cyclic page tree" do
    it "reports a :cycle PageTreeError instead of overflowing the stack" do
      doc = HexaPDF::Document.new
      root = doc.catalog[:Pages] = doc.add({Type: :Pages, Count: 1})
      child = doc.add({Type: :Pages, Count: 1})
      root[:Kids] << child
      child[:Kids] << root

      error = assert_raises(HexaPDF::PageTreeError) { root.page(0) }
      assert_equal(:cycle, error.reason)
      assert_raises(HexaPDF::PageTreeError) { root.each_page.to_a }

      audit = root.audit_page_tree
      refute(audit.healthy?)
      assert(audit.errors.any? {|e| e.reason == :cycle })
    end
  end

  describe "hexapdf pages CLI" do
    it "prints the count and verified pages and reports corrupt trees with exit status 1" do
      healthy = File.join(tmpdir, 'cli-healthy.pdf')
      build_healthy_shared_pdf(healthy)
      corrupt = File.join(tmpdir, 'cli-corrupt.pdf')
      build_corrupt_claimed_pdf(corrupt)

      root_dir = File.expand_path('../../..', __dir__)
      ruby = RbConfig.ruby
      lib = File.join(root_dir, 'lib')
      bin = File.join(root_dir, 'bin', 'hexapdf')

      out, err, status = Open3.capture3(ruby, '-I', lib, bin, 'pages', healthy, '--summaries')
      assert(status.success?, "healthy CLI failed: #{err}")
      assert_match(/^Pages: 3$/, out)
      assert_includes(out, 'NEW-REV2-PAGE-A')
      assert_includes(out, 'OLD-REV1-PAGE-2')
      assert_includes(out, 'revision=1')
      assert(err.empty?)

      plain_out, plain_err, plain_status = Open3.capture3(ruby, '-I', lib, bin, 'pages', healthy)
      assert(plain_status.success?, "plain healthy CLI failed: #{plain_err}")
      assert_match(/^\s+2\. object=\(4,0\) revision=1 xref_offset=\d+$/, plain_out)

      json_out, _json_err, json_status = Open3.capture3(ruby, '-I', lib, bin, 'pages',
                                                        healthy, '--json')
      assert(json_status.success?)
      json = JSON.parse(json_out)
      assert_equal(3, json['declared_count'])
      assert(json['healthy'])
      assert_equal([0, 1, 2], json['pages'].map {|page| page['index'] })

      cout, cerr, cstatus = Open3.capture3(ruby, '-I', lib, bin, 'pages', corrupt, '--summaries')
      refute(cstatus.success?)
      assert_match(/^Pages: 3$/, cout)
      assert_includes(cout, 'NEW-REV2-PAGE-A')
      assert_includes(cout, 'NEW-REV2-PAGE-C')
      refute_includes(cout, 'OLD-REV1-PAGE-2')
      assert_includes(cerr, 'Page tree error:')
      assert_match(/revision 2/, cerr)
      assert_match(/logical page index 1/, cerr)

      jout, jerr, jstatus = Open3.capture3(ruby, '-I', lib, bin, 'pages', corrupt, '--json')
      refute(jstatus.success?)
      jdoc = JSON.parse(jout)
      refute(jdoc['healthy'])
      reason = jdoc['errors'].find {|error| error['reason'] == 'unreadable_object' }
      assert_equal(1, reason['revision_index'])
      assert_equal(1, reason['page_index'])
      assert_equal([1, 1], reason['page_range'])
      assert_equal([4, 0], reason['kid_reference'])
    end
  end

end
