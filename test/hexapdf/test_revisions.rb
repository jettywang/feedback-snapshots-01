# -*- encoding: utf-8 -*-

require 'test_helper'
require 'hexapdf/revisions'
require 'hexapdf/document'
require 'stringio'

describe HexaPDF::Revisions do
  before do
    @io = StringIO.new(<<~EOF)
      %PDF-1.7
      1 0 obj
      10
      endobj

      2 0 obj
      20
      endobj

      xref
      0 3
      0000000000 65535 f 
      0000000009 00000 n 
      0000000028 00000 n 
      trailer
      << /Size 3 >>
      startxref
      47
      %%EOF

      2 0 obj
      300
      endobj

      3 0 obj
      << /Type /XRef /Size 4 /Index [2 1] /W [1 1 1] /Filter /ASCIIHexDecode /Length 6
      >>stream
      019E00
      endstream
      endobj

      2 0 obj
      200
      endobj

      xref
      2 2
      0000000301 00000 n 
      0000000178 00000 n 
      trailer
      << /Size 4 /Prev 47 >>
      startxref
      321
      %%EOF

      2 0 obj
      400
      endobj

      xref
      2 1
      0000000422 00000 n 
      trailer
      << /Size 4 /Prev 321 /XRefStm 178 >>
      startxref
      442
      %%EOF
    EOF
    @doc = HexaPDF::Document.new(io: @io)
    @revisions = @doc.revisions
  end

  describe "initialize" do
    it "automatically loads all revisions from the underlying IO object" do
      assert_kind_of(HexaPDF::Parser, @revisions.parser)
      assert_equal(20, @revisions.all[0].object(2).value)
      assert_equal(200, @revisions.all[1].object(2).value)
      # The last revision is a hybrid-reference revision: the cross-reference stream (pointing to
      # the object with value 300) overrides the cross-reference table entry (value 400).
      assert_equal(300, @revisions.all[2].object(2).value)
    end

    it "creates an empty revision when not using initial revisions" do
      revisions = HexaPDF::Revisions.new(@doc)
      assert_equal(1, revisions.all.count)
    end
  end

  it "returns the next free oid" do
    assert_equal(4, @revisions.next_oid)
  end

  describe "object" do
    it "accepts a Reference object as argument" do
      assert_equal(300, @revisions.object(HexaPDF::Reference.new(2, 0)).value)
    end

    it "accepts an object number as arguments" do
      assert_equal(300, @revisions.object(2).value)
    end

    it "returns nil for unknown object references" do
      assert_nil(@revisions.object(100))
    end

    it "returns a null object for freed objects" do
      @revisions.delete_object(2)
      assert(@revisions.object(2).null?)
    end
  end

  describe "object?" do
    it "works with a Reference object as argument" do
      assert(@revisions.object?(HexaPDF::Reference.new(2, 0)))
    end

    it "works with an object number as arguments" do
      assert(@revisions.object?(2))
    end

    it "returns false when no object is found" do
      refute(@revisions.object?(20))
    end

    it "returns true for freed objects" do
      @revisions.delete_object(2)
      assert(@revisions.object?(2))
    end
  end

  describe "add_object" do
    before do
      @obj = HexaPDF::Object.new(5)
    end

    it "adds the object to the current revision" do
      @revisions.add_object(@obj)
      assert_same(@obj, @revisions.current.object(@obj))
    end

    it "returns the added object" do
      obj = @revisions.add_object(@obj)
      assert_same(@obj, obj)
    end

    it "returns the given object if it is already stored in the document" do
      obj = @revisions.add_object(@obj)
      assert_same(obj, @revisions.add_object(obj))
    end

    it "fails if the object number is already associated with another object" do
      @revisions.add_object(@obj)
      assert_raises(HexaPDF::Error) { @revisions.add_object(@doc.wrap(5, oid: @obj.oid)) }
    end

    it "automatically assign an object number for direct objects" do
      assert_equal(4, @revisions.add_object(@obj).oid)
    end
  end

  describe "delete_object" do
    it "works with a Reference object as argument" do
      @revisions.delete_object(@doc.object(2))
      assert(@revisions.object(2).null?)
    end

    it "works with an object number as arguments" do
      @revisions.delete_object(2)
      assert(@revisions.object(2).null?)
    end

    it "deletes an object only in the most recent revision" do
      @revisions.delete_object(2)
      assert_equal(20, @revisions.all[0].object(2).value)
      assert_equal(200, @revisions.all[1].object(2).value)
      assert(@revisions.all[2].object(2).null?)
    end
  end

  describe "each_object" do
    before do
      @obj3 = @revisions.object(3).value
    end

    it "iterates over the current objects" do
      assert_equal([10, 300, @obj3], @revisions.each_object(only_current: true).sort.map(&:value))
    end

    it "iterates over all objects" do
      assert_equal([@obj3, 300, 200, @obj3, 10, 20],
                   @revisions.each_object(only_current: false).map(&:value))
    end

    it "iterates over all loaded objects" do
      assert_equal([@obj3], @revisions.each_object(only_loaded: true).map(&:value))
      assert_equal(300, @revisions.object(2).value)
      assert_equal([300, @obj3], @revisions.each_object(only_loaded: true).sort.map(&:value))
    end

    it "yields the revision as second argument if the block accepts exactly two arguments" do
      data = [@obj3, @revisions.all[-1], 300, @revisions.all[-1], 10, @revisions.all[0]]
      @revisions.each_object do |obj, rev|
        assert_equal(data.shift, obj.value)
        assert_equal(data.shift, rev)
      end
      assert(data.empty?)
    end
  end

  describe "add" do
    it "adds an empty revision as the current revision" do
      rev = @revisions.add
      assert_equal({Size: 4}, rev.trailer.value)
      assert_equal(rev, @revisions.current)
    end
  end

  describe "merge" do
    it "does nothing when only one revision is specified" do
      @revisions.merge(1..1)
      assert_equal(3, @revisions.all.size)
    end

    it "merges the higher into the the lower revision" do
      @revisions.merge
      assert_equal(1, @revisions.all.size)
      assert_equal([10, 300, @doc.object(3).value], @revisions.current.each.to_a.sort.map(&:value))
    end

    it "handles objects correctly that are in multiple revisions" do
      @revisions.current.add(@revisions.all[0].object(1))
      @revisions.merge
      assert_equal(1, @revisions.each.to_a.size)
      assert_equal([10, 300, @doc.object(3).value], @revisions.current.each.to_a.sort.map(&:value))
    end
  end

  it "handles invalid PDFs that have a loop via the xref /Prev or /XRefStm entries" do
    io = StringIO.new(<<~EOF)
      %PDF-1.7
      1 0 obj
      10
      endobj

      xref
      0 2
      0000000000 65535 f 
      0000000009 00000 n 
      trailer
      << /Size 2 /Prev 148>>
      startxref
      28
      %%EOF

      2 0 obj
      300
      endobj

      xref
      2 1
      0000000301 00000 n 
      trailer
      << /Size 3 /Prev 28 /XRefStm 148>>
      startxref
      148
      %%EOF
    EOF
    doc = HexaPDF::Document.new(io: io)
    assert_equal(2, doc.revisions.count)
  end

  it "merges a completely empty revision with just a /XRefStm with the previous revision" do
    io = StringIO.new(<<~EOF) # 2 28 3 47
      %PDF-1.7
      1 0 obj
      10
      endobj
      xref
      0 2
      0000000000 65535 f 
      0000000009 00000 n 
      trailer
      << /Size 2 >>
      startxref
      27
      %%EOF

      2 0 obj
      20
      endobj

      3 0 obj
      << /Type /XRef /Size 4 /Index [2 1] /W [1 1 1] /Filter /ASCIIHexDecode /Length 6
      >>stream
      017600
      endstream
      endobj

      xref
      2 2
      0000000000 65535 f 
      0000000137 00000 n 
      trailer
      << /Size 4 /Prev 27>>
      startxref
      260
      %%EOF

      xref
      0 0
      trailer
      << /Size 4 /Prev 260 /XRefStm 137>>
      startxref
      360
      %%EOF
    EOF
    doc = HexaPDF::Document.new(io: io, config: {'parser.try_xref_reconstruction' => false})
    assert_equal(2, doc.revisions.count)
    assert_equal(10, doc.object(1).value)
    assert_equal(20, doc.object(2).value)
  end

  # Builds a self-consistent single-revision hybrid-reference PDF and returns it as a StringIO.
  #
  # +bodies+ is an array of +[oid, value]+ pairs rendered in order; duplicate oids are allowed so
  # that the cross-reference table and stream can point to different bodies of one object.
  # +table_oid_pos+ maps an oid to the body position the cross-reference table points to.
  # +stream_oids+ lists the oids covered by the cross-reference stream, each mapped in
  # +stream_oid_pos+ to the body position the stream entry must point to. If +truncated_entries+ is
  # given, the stream data is cut after that many entries while /Index still declares the full
  # range.
  def build_hybrid_pdf(bodies:, table_oid_pos:, stream_oids:, stream_oid_pos:, truncated_entries: nil)
    out = String.new
    emit = ->(s) { pos = out.bytesize; out << s; pos }
    emit.call("%PDF-1.7\n") # lead-in so no indirect object starts at the invalid offset 0
    bodies.each {|oid, value| emit.call("#{oid} 0 obj\n#{value}\nendobj\n\n") }

    first = stream_oids.first
    full_body = stream_oids.map {|oid| ent(1, stream_oid_pos[oid], 0) }.join
    body = truncated_entries ? full_body.byteslice(0, truncated_entries * 6) : full_body
    hex = body.unpack1('H*') + '>'
    all_oids = (bodies.map(&:first) | stream_oids).sort
    xref_oid = all_oids.max + 1
    size = xref_oid + 1
    header = "#{xref_oid} 0 obj\n"
    dict = "<< /Type /XRef /Size #{size} /Index [#{first} #{stream_oids.length}] /W [1 4 1] " \
           "/Filter /ASCIIHexDecode /Length #{hex.bytesize}\n>>stream\n"
    xref_obj_pos = out.bytesize
    emit.call(header + dict + hex + "\nendstream\nendobj\n\n")

    plain = "xref\n0 #{size}\n"
    size.times do |oid|
      if (pos = table_oid_pos[oid])
        plain << "#{pos.to_s.rjust(10, '0')} 00000 n \n"
      else
        plain << "0000000000 65535 f \n"
      end
    end
    startxref = out.bytesize
    plain << "trailer\n<< /Size #{size} /XRefStm #{xref_obj_pos} >>\n" \
             "startxref\n#{startxref}\n%%EOF\n"
    emit.call(plain)
    StringIO.new(out)
  end

  def ent(type, field2, field3)
    [type, field2, field3].pack('CNC')
  end

  it "preserves the complementary and same-number override semantics of a hybrid revision" do
    bodies = []
    bodies << [1, '10']
    bodies << [2, '200']
    bodies << [2, '999']
    bodies << [3, '300']
    bodies << [4, '400']

    # Compute body offsets deterministically from the rendered prefix lengths.
    offset = "%PDF-1.7\n".bytesize
    body_positions = bodies.map do |oid, value|
      pos = offset
      offset += "#{oid} 0 obj\n#{value}\nendobj\n\n".bytesize
      [[oid, value], pos]
    end.to_h
    pos_200 = body_positions[[2, '200']]
    pos_999 = body_positions[[2, '999']]
    pos_3 = body_positions[[3, '300']]
    pos_4 = body_positions[[4, '400']]

    io = build_hybrid_pdf(
      bodies: bodies,
      table_oid_pos: {1 => body_positions[[1, '10']], 2 => pos_200, 3 => pos_3},
      stream_oids: [2, 3, 4],
      stream_oid_pos: {2 => pos_999, 3 => pos_3, 4 => pos_4}
    )
    doc = HexaPDF::Document.new(io: io, config: {'parser.try_xref_reconstruction' => false})
    section = doc.revisions.current.xref_section

    # Object 2 is in both indexes; the stream entry (999) must override the table entry (200).
    entry2 = section[2, 0]
    assert(entry2.in_use?)
    assert_equal(:stream, section.entry_source(entry2))
    assert(section.entry_overridden?(entry2))
    assert_equal(999, doc.object(2).value)

    # Object 4 exists only in the stream and is kept complementarily (the table marks it free).
    entry4 = section[4, 0]
    assert(entry4.in_use?)
    assert_equal(:stream, section.entry_source(entry4))
    refute(section.entry_overridden?(entry4))
    assert_equal(400, doc.object(4).value)

    # Object 1 exists only in the table and is unaffected.
    assert_equal(:table, section.entry_source(section[1, 0]))
    assert_equal(10, doc.object(1).value)
  end

  it "keeps unreadable compressed entries unresolved with provenance instead of substituting a table position" do
    bodies = [[1, '10'], [2, '200'], [4, '400'], [5, '500']]
    offset = "%PDF-1.7\n".bytesize
    body_positions = bodies.map do |oid, value|
      pos = offset
      offset += "#{oid} 0 obj\n#{value}\nendobj\n\n".bytesize
      [oid, pos]
    end.to_h

    io = build_hybrid_pdf(
      bodies: bodies,
      table_oid_pos: {1 => body_positions[1], 2 => body_positions[2]},
      stream_oids: [2, 3, 4, 5],
      stream_oid_pos: {2 => body_positions[2], 3 => offset, 4 => body_positions[4],
                       5 => body_positions[5]},
      truncated_entries: 2
    )
    doc = HexaPDF::Document.new(io: io, config: {'parser.try_xref_reconstruction' => false})
    refute(doc.revisions.parser.reconstructed?)
    section = doc.revisions.current.xref_section

    # The two readable stream entries (oids 2 and 3) take precedence over the table.
    assert_equal(:stream, section.entry_source(section[2, 0]))
    assert(section.entry_overridden?(section[2, 0]))
    assert_equal(200, doc.object(2).value)

    # The truncated object numbers (4 and 5) stay unresolved but carry revision and range. The
    # table only knows them as free entries, so the unresolved stream range is not masked by a
    # verified substitute.
    [4, 5].each do |oid|
      unknown = section.unknown_entry(oid)
      refute_nil(unknown)
      assert(unknown.unknown?)
      refute(unknown.verified?)
      assert_equal(:stream, section.entry_source(unknown))
      assert_equal(0, section.entry_revision(unknown))
      assert_equal([2, 5], section.entry_range(unknown))
      assert(section[oid].free?)
    end

    # Query order must not change the resolved, healthy content: the same object numbers resolve
    # to the same values regardless of the order in which they are requested.
    oids = [1, 2, 4, 5]
    forward = oids.map {|oid| [oid, doc.object(oid)&.value] }.to_h
    reverse = oids.reverse.map {|oid| [oid, doc.object(oid)&.value] }.to_h
    assert_equal(forward, reverse)
    assert_equal(10, doc.object(1).value)
    assert_equal(200, doc.object(2).value)
  end

  it "uses the reconstructed revision if errors are found when loading from an IO" do
    io = StringIO.new(<<~EOF)
      %PDF-1.7
      1 0 obj
      10
      endobj

      xref
      0 2
      0000000000 65535 f 
      0000000009 00000 n 
      trailer
      << /Size 5 >>
      startxref
      28
      %%EOF

      2 0 obj
      300
      endobj

      xref
      2 1
      0000000301 00000 n 
        trailer
      << /Size 3 /Prev 100>>
      startxref
      139
      %%EOF
    EOF
    doc = HexaPDF::Document.new(io: io)
    assert_equal(2, doc.revisions.count)
    assert_same(doc.revisions.all[0].trailer.value, doc.revisions.all[1].trailer.value)

    assert_raises(HexaPDF::MalformedPDFError) do
      HexaPDF::Document.new(io: io, config: {'parser.try_xref_reconstruction' => false})
    end
  end

  describe "linearzied PDFs" do
    before  do
      @io = StringIO.new(+<<~EOF)
        %PDF-1.2
        5 0 obj
        <</Linearized 1>>
        endobj
        xref
        5 1
        0000000009 00000 n
        trailer
        <</ID[(a)(b)]/Info 1 0 R/Root 2 0 R/Size 6/Prev 394>>
        %
        1 0 obj
        <</ModDate(D:20221205233910+01'00')/Producer(HexaPDF version 0.27.0)>>
        endobj
        2 0 obj
        <</Type/Catalog/Pages 3 0 R>>
        endobj
        3 0 obj
        <</Type/Pages/Kids[4 0 R]/Count 1>>
        endobj
        4 0 obj
        <</Type/Page/MediaBox[0 0 595 842]/Parent 3 0 R/Resources<<>>>>
        endobj
        xref
        0 5
        0000000000 65535 f 
        0000000133 00000 n 
        0000000219 00000 n 
        0000000264 00000 n 
        0000000315 00000 n 
        trailer
        <</ID[(a)(b)]/Info 1 0 R/Root 2 0 R/Size 5>>
        startxref
        41
        %%EOF
      EOF
    end

    it "merges the two revisions of a linearized PDF into one" do
      doc = HexaPDF::Document.new(io: @io, config: {'parser.try_xref_reconstruction' => false})
      assert(doc.revisions.parser.linearized?)
      assert_equal(1, doc.revisions.count)
      assert_same(5, doc.revisions.current.xref_section.max_oid)
    end

    it "works for a fake linearized PDF where the first xref section isn't actually used" do
      @io.string[-9..-1] = "394\n%%EOF\n"
      doc = HexaPDF::Document.new(io: @io, config: {'parser.try_xref_reconstruction' => false})
      assert(doc.revisions.parser.linearized?)
      assert_equal(1, doc.revisions.count)
      assert_same(4, doc.revisions.current.xref_section.max_oid)
    end
  end
end
