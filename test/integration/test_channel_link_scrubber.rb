# frozen_string_literal: true

require "helper"

class IntegrationTestChannelLinkScrubber < Loofah::TestCase
  EXTERNAL_HOST = "partner.example.com"

  # A relative link, a registered external link carrying author-declared rel tokens, and an
  # unregistered external link that must keep navigating in the same window.
  MANUSCRIPT = <<~HTML.delete("\n")
    <a href="/local/path">relative</a>
    <a href="https://partner.example.com/press">registered</a>
    <a href="https://elsewhere.example.org/post" rel="nofollow ugc">unregistered</a>
  HTML

  LOOFAH_HTML_DOCUMENT_FRAGMENT_CLASSES.each do |klass|
    context klass do
      let(:klass) { klass }

      def channel_scrubber(channel)
        Loofah::Scrubbers::ChannelLink.new(channel: channel, external_hosts: [EXTERNAL_HOST])
      end

      def parse(html)
        klass.parse(html)
      end

      def anchor_by_text(html, label)
        parse(html).css("a").find { |anchor| anchor.content == label }
      end

      def assert_no_markers(html)
        refute_match(/data-loofah-(target|rel)/, html)
      end

      context "argument validation" do
        it "rejects unknown channels" do
          assert_raises(ArgumentError) do
            Loofah::Scrubbers::ChannelLink.new(channel: :world, external_hosts: [EXTERNAL_HOST])
          end
        end
      end

      context "scrubbing for the public channel" do
        it "only opens registered external links in a new window with noopener" do
          output = parse(MANUSCRIPT).scrub!(channel_scrubber(:public)).to_html

          relative = anchor_by_text(output, "relative")
          assert_nil relative["target"]
          assert_nil relative["rel"]

          registered = anchor_by_text(output, "registered")
          assert_equal "_blank", registered["target"]
          assert_equal "noopener", registered["rel"]

          unregistered = anchor_by_text(output, "unregistered")
          assert_nil unregistered["target"]
          assert_equal "nofollow ugc", unregistered["rel"]
        end

        it "keeps anchor links and relative links in the same window" do
          markup = '<a href="#section">anchor</a><a href="../sibling">dotdot</a>'
          output = parse(markup).scrub!(channel_scrubber(:public)).to_html
          assert_no_markers(output)

          parse(output).css("a").each do |anchor|
            assert_nil anchor["target"]
            assert_nil anchor["rel"]
          end
        end

        it "preserves nofollow, ugc and other author-declared rel tokens" do
          markup = %(<a href="https://#{EXTERNAL_HOST}/x" rel="nofollow ugc help">link</a>)
          output = parse(markup).scrub!(channel_scrubber(:public)).to_html

          anchor = anchor_by_text(output, "link")
          assert_equal "_blank", anchor["target"]
          assert_equal %w[nofollow ugc help noopener], anchor["rel"].split(/\s+/)
        end

        it "does not duplicate noopener when the author already declared it" do
          markup = %(<a href="https://#{EXTERNAL_HOST}/x" rel="noopener">link</a>)
          output = parse(markup).scrub!(channel_scrubber(:public)).to_html

          anchor = anchor_by_text(output, "link")
          assert_equal "_blank", anchor["target"]
          assert_equal ["noopener"], anchor["rel"].split(/\s+/)
        end

        it "is idempotent when run twice" do
          doc = parse(MANUSCRIPT).scrub!(channel_scrubber(:public)).scrub!(channel_scrubber(:public))

          assert_equal doc.to_html, parse(MANUSCRIPT).scrub!(channel_scrubber(:public)).to_html
        end
      end

      context "re-publishing through the internal channel after the public channel" do
        def public_then_internal
          html = parse(MANUSCRIPT).scrub!(channel_scrubber(:public)).to_html
          [html, parse(html).scrub!(channel_scrubber(:internal)).to_html]
        end

        it "withdraws the windowing attributes from the registered link" do
          _public_html, internal_html = public_then_internal
          assert_no_markers(internal_html)

          registered = anchor_by_text(internal_html, "registered")
          assert_nil registered["target"]
          assert_nil registered["rel"]
        end

        it "leaves relative and unregistered links navigating in the same window" do
          _public_html, internal_html = public_then_internal

          relative = anchor_by_text(internal_html, "relative")
          assert_nil relative["target"]
          assert_nil relative["rel"]

          unregistered = anchor_by_text(internal_html, "unregistered")
          assert_nil unregistered["target"]
          assert_equal "nofollow ugc", unregistered["rel"]
        end

        it "keeps rel tokens another scrubber appended after the public scrub" do
          public_html = parse(MANUSCRIPT).scrub!(channel_scrubber(:public)).to_html
          with_noreferrer = parse(public_html).scrub!(:noreferrer).to_html
          internal_html = parse(with_noreferrer).scrub!(channel_scrubber(:internal)).to_html

          registered = anchor_by_text(internal_html, "registered")
          assert_nil registered["target"]
          assert_equal ["noreferrer"], registered["rel"].split(/\s+/)
        end

        it "keeps author-declared noopener instead of removing it" do
          markup = %(<a href="https://#{EXTERNAL_HOST}/x" rel="noopener nofollow">link</a>)
          public_html = parse(markup).scrub!(channel_scrubber(:public)).to_html
          internal_html = parse(public_html).scrub!(channel_scrubber(:internal)).to_html

          anchor = anchor_by_text(internal_html, "link")
          assert_nil anchor["target"]
          assert_equal %w[noopener nofollow], anchor["rel"].split(/\s+/)
        end

        it "restores an author-declared target instead of deleting it" do
          markup = %(<a href="https://#{EXTERNAL_HOST}/x" target="_top">link</a>)
          public_html = parse(markup).scrub!(channel_scrubber(:public)).to_html
          internal_html = parse(public_html).scrub!(channel_scrubber(:internal)).to_html

          anchor = anchor_by_text(internal_html, "link")
          assert_equal "_top", anchor["target"]
        end

        # This is the acceptance check an append-only implementation cannot pass: a scrubber that
        # only adds target="_blank"/noopener without recording provenance leaves the attributes in
        # place on the second channel.
        it "requires the second-channel scrub to actually withdraw the windowing attributes" do
          public_html = parse(MANUSCRIPT).scrub!(channel_scrubber(:public)).to_html
          internal_html = parse(public_html).scrub!(channel_scrubber(:internal)).to_html

          registered = anchor_by_text(internal_html, "registered")
          refute_equal "_blank", registered["target"]
          refute_includes(registered["rel"].to_s.split(/\s+/), "noopener")
        end
      end

      context "replaying the channels in reverse order" do
        it "is a no-op internally first, then opens the registered link publicly" do
          internal_html = parse(MANUSCRIPT).scrub!(channel_scrubber(:internal)).to_html
          assert_no_markers(internal_html)
          assert_equal MANUSCRIPT, internal_html

          public_html = parse(internal_html).scrub!(channel_scrubber(:public)).to_html
          registered = anchor_by_text(public_html, "registered")
          assert_equal "_blank", registered["target"]
          assert_equal "noopener", registered["rel"]

          relative = anchor_by_text(public_html, "relative")
          assert_nil relative["target"]

          unregistered = anchor_by_text(public_html, "unregistered")
          assert_nil unregistered["target"]
          assert_equal "nofollow ugc", unregistered["rel"]
        end

        it "round-trips back to the original manuscript through both orders" do
          public_first = parse(MANUSCRIPT).scrub!(channel_scrubber(:public)).to_html
          internal_after = parse(public_first).scrub!(channel_scrubber(:internal)).to_html
          assert_equal MANUSCRIPT, internal_after

          internal_first = parse(MANUSCRIPT).scrub!(channel_scrubber(:internal)).to_html
          public_after = parse(internal_first).scrub!(channel_scrubber(:public)).to_html
          internal_again = parse(public_after).scrub!(channel_scrubber(:internal)).to_html
          assert_equal MANUSCRIPT, internal_again
        end
      end
    end
  end
end
