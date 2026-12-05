# frozen_string_literal: true

require "helper"

class UnitTestTextEvidence < Loofah::TestCase
  describe Loofah::TextEvidence do
    it "analyzes a fragment through the module method" do
      fragment = Loofah.html5_fragment("<p>one</p><p>two</p>")
      report = Loofah::TextEvidence.analyze(fragment)

      assert_equal fragment.to_text, report.text
      assert_equal fragment, report.document
    end

    it "returns empty results for a document without a body scope" do
      document = Loofah.html5_document("<html><head><title>t</title></head></html>")
      report = document.to_text_evidence

      assert_equal document.to_text, report.text
      assert_empty report.spans
    end

    it "accepts the same options as to_text" do
      fragment = Loofah.html5_fragment("<p>a &amp; b</p>")

      report = fragment.to_text_evidence(encode_special_chars: false)
      assert_equal fragment.to_text(encode_special_chars: false), report.text
      assert_equal false, report.options[:encode_special_chars]
    end

    it "does not modify the document" do
      fragment = Loofah.html5_fragment("<p>alpha</p><p>beta</p>")
      before = fragment.to_s

      fragment.to_text_evidence

      assert_equal before, fragment.to_s
    end

    it "maps every kind to a JSON-friendly string" do
      report = Loofah.html5_fragment("<div>a<br>b\nc</div>").to_text_evidence

      report.to_h["spans"].each do |span|
        assert_kind_of String, span["kind"]
        assert_equal [Integer, Integer], span["range"].map(&:class)
      end
    end
  end
end
