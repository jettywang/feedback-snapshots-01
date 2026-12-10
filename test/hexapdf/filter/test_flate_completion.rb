# -*- encoding: utf-8; frozen_string_literal: true -*-

require_relative 'common'
require 'hexapdf/document'
require 'hexapdf/filter/flate_decode'
require 'stringio'
require 'zlib'

describe HexaPDF::Filter::FlateDecode do
  Flate = HexaPDF::Filter::FlateDecode
  Completion = Flate::Completion

  let(:plain) do
    ("PDF content line %04d: BT /F1 12 Tf (Flate segment completion) Tj ET\n" % 0) * 120
  end
  let(:compressed) { Zlib::Deflate.deflate(plain) }

  def segments_for(data, chunk_size)
    Flate.segments(feeder(data.b, chunk_size)).to_a
  end

  def terminal_segment(events)
    events.last
  end

  def preview_data(events)
    events.select(&:preview?).map(&:data).join
  end

  def with_strict_flate_errors(value)
    previous = HexaPDF::GlobalConfiguration['filter.flate.on_error']
    HexaPDF::GlobalConfiguration['filter.flate.on_error'] = proc { value }
    yield
  ensure
    HexaPDF::GlobalConfiguration['filter.flate.on_error'] = previous
  end

  describe "segment status contract" do
    it "expresses preview, temporary empty output and confirmed completion separately" do
      events = segments_for(compressed, 1)

      assert(events.any?(&:empty?), "expected temporary :empty segments while buffering small chunks")
      assert(events.any?(&:preview?), "expected :preview segments with decoded data")
      terminals = events.select(&:terminal?)
      assert_equal(1, terminals.size)
      assert(terminals.last.complete?)
      assert(terminals.last.receipt.complete?)
      assert_equal(Completion::STATE_COMPLETE, terminals.last.receipt.state)
      assert_equal(plain, preview_data(events))
      assert_equal(plain.bytesize, terminals.last.receipt.bytes_decoded)
    end

    it "keeps the terminal verdict and decoded range independent of chunk granularity" do
      [1, 2, 3, 7, 16, 64, 4096].each do |chunk_size|
        events = segments_for(compressed, chunk_size)
        terminal = terminal_segment(events)
        assert(terminal.complete?, "chunk size #{chunk_size}: expected complete terminal")
        assert(terminal.receipt.complete?, "chunk size #{chunk_size}: expected verified receipt")
        assert_equal(plain, preview_data(events), "chunk size #{chunk_size}: data mismatch")
        assert_equal(plain, Flate.decode(feeder(compressed, chunk_size)),
                     "Flate.decode mismatch at chunk size #{chunk_size}")
      end
    end

    it "treats empty whole input as the accepted empty-stream completion" do
      assert_equal('', Flate.decode(Fiber.new { '' }))
      assert_equal('', Flate.decode(Fiber.new {}))

      events = Flate.segments(Fiber.new { '' }).to_a
      terminal = events.last
      assert(terminal.complete?)
      assert(terminal.receipt.empty?)
      assert_equal(Completion::STATE_EMPTY, terminal.receipt.state)
    end

    it "does not treat empty fragments interleaved with data as end of stream" do
      head = compressed.byteslice(0, 5)
      middle = compressed.byteslice(5, 12)
      tail = compressed.byteslice(17..)
      source = lambda do |chunks|
        Fiber.new do
          chunks.each { |chunk| Fiber.yield(chunk) }
          nil
        end
      end

      events = Flate.segments(source.call([head, '', middle, '', tail])).to_a
      assert(events.any?(&:empty?))
      assert(events.last.complete?)
      assert_equal(plain, Flate.decode(source.call([head, '', middle, '', tail])))
    end
  end

  describe "missing tail" do
    let(:truncated) { compressed.byteslice(0, compressed.bytesize - 3) }

    it "reports a terminal error without a completion receipt at every granularity" do
      [1, 7, 64, 4096].each do |chunk_size|
        events = segments_for(truncated, chunk_size)
        terminal = terminal_segment(events)

        assert(terminal.error?, "chunk #{chunk_size}: expected :error terminal, got #{terminal.status}")
        assert(terminal.receipt.incomplete?,
               "chunk #{chunk_size}: expected incomplete receipt, got #{terminal.receipt&.state}")
        assert_equal(Completion::STATE_INCOMPLETE, terminal.receipt.state)
        assert(terminal.error.is_a?(HexaPDF::FilterError))
        assert(events.none?(&:complete?), "chunk #{chunk_size}: no complete receipt may be emitted")

        error = assert_raises(HexaPDF::FilterError) do
          Flate.decode(feeder(truncated, chunk_size))
        end
        assert_match(/missing its complete end|Problem while decoding Flate/, error.message)

        assert_equal(plain, preview_data(events),
                     "chunk #{chunk_size}: truncated prefix preview should preserve all output")
      end
    end

    it "keeps the legacy fiber best-effort output but attaches an incomplete receipt" do
      [1, 4096].each do |chunk_size|
        fiber = Flate.decoder(feeder(truncated, chunk_size))
        collected = collector(fiber)

        assert_equal(plain, collected, "legacy fiber still yields the recoverable prefix")
        assert(fiber.completion.incomplete?)
        assert(fiber.completion.error.is_a?(HexaPDF::FilterError))
      end
    end

    it "raises through the legacy fiber when the strict on_error policy is active" do
      with_strict_flate_errors(true) do
        assert_raises(HexaPDF::FilterError) do
          collector(Flate.decoder(feeder(truncated, 1)))
        end
      end
    end

    it "does not let an early preview establish the trusted completion scope" do
      enumerator = Flate.segments(feeder(truncated, 1))
      preview = nil
      enumerator.each do |segment|
        if segment.preview?
          preview = segment
          break
        end
      end
      refute_nil(preview)
      assert(preview.data.bytesize > 0)

      [1, 2, 100, 4096].each do |chunk_size|
        terminal = segments_for(truncated, chunk_size).last
        assert(terminal.error?, "truncated stream must stay unconfirmed at chunk #{chunk_size}")
      end
      [1, 2, 100, 4096].each do |chunk_size|
        terminal = segments_for(compressed, chunk_size).last
        assert(terminal.complete?, "healthy stream must be confirmed at chunk #{chunk_size}")
      end
    end
  end

  describe "multiple objects in one PDF" do
    def build_synthetic_pdf
      good_a = ("ALPHA neighbor object content\n" * 50).b
      good_b = ("BETA neighbor object content\n" * 50).b
      bad_plain = ("GAMMA missing-tail object content\n" * 50).b
      enc_a = Zlib::Deflate.deflate(good_a)
      enc_b = Zlib::Deflate.deflate(good_b)
      enc_bad_full = Zlib::Deflate.deflate(bad_plain)
      enc_bad = enc_bad_full.byteslice(0, enc_bad_full.bytesize - 4)

      document = HexaPDF::Document.new
      [enc_a, enc_bad, enc_b].each do |encoded|
        page = document.pages.add
        page.contents = "placeholder"
        stream = document.deref(page[:Contents])
        stream.stream = HexaPDF::StreamData.new(StringIO.new(encoded), filter: :FlateDecode)
        stream.set_filter(:FlateDecode)
      end

      io = StringIO.new(''.b)
      document.write(io)
      io.string
    end

    def export_page_content(page, document, chunk_size)
      stream = document.deref(page[:Contents])
      events = Flate.segments(stream.raw_stream.fiber(chunk_size)).to_a
      [stream, events.last, preview_data(events)]
    end

    it "keeps confirmed complete neighboring objects usable when one stream lacks its tail" do
      pdf = build_synthetic_pdf
      document = HexaPDF::Document.new(io: StringIO.new(pdf))
      pages = document.pages.to_a
      assert_equal(3, pages.size)

      expected_status = [:complete, :error, :complete]
      expected_receipt = [true, false, true]

      [1, 64, 4096].each do |chunk_size|
        pages.each_with_index do |page, index|
          stream, terminal, _data = export_page_content(page, document, chunk_size)

          assert_equal(:FlateDecode, stream[:Filter])
          assert_equal(expected_status[index], terminal.status,
                       "chunk #{chunk_size} object #{index}: terminal #{terminal.status}")
          if expected_receipt[index]
            assert(terminal.receipt.complete?)
          else
            assert(terminal.receipt.incomplete?)
            assert(terminal.error.is_a?(HexaPDF::FilterError))
          end
        end

        _stream_a, _term_a, data_a = export_page_content(pages[0], document, chunk_size)
        _stream_b, _term_b, data_b = export_page_content(pages[2], document, chunk_size)
        assert_includes(data_a, 'ALPHA neighbor object content')
        assert_includes(data_b, 'BETA neighbor object content')

        bad_fiber = document.deref(pages[1][:Contents]).stream_decoder
        collector(bad_fiber)
        assert(bad_fiber.completion.incomplete?)
        good_fiber = document.deref(pages[0][:Contents]).stream_decoder
        collector(good_fiber)
        assert(good_fiber.completion.complete?)
      end
    end
  end
end
