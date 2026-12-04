# frozen_string_literal: true

RSpec.describe Dry::Configurable::Config, "#public_excerpt" do
  subject(:parent_class) do
    Class.new do
      extend Dry::Configurable

      setting :db do
        setting :host, default: "localhost"
        setting :password, default: "super-secret"
        setting :ports, default: [5432]
      end

      setting :cache do
        setting :host, default: "localhost"
        setting :ttl, default: 3600
        setting :password, default: "cache-secret"
      end

      setting :queue do
        setting :broker do
          setting :url, default: "amqp://localhost"
          setting :token, default: "broker-token"
        end
      end
    end
  end

  let(:whitelist) do
    {db: [:host], cache: [:host], queue: {broker: [:url]}}
  end

  before do
    # An explicit assignment whose value happens to equal the setting's default.
    parent_class.config.db.host = "localhost"
  end

  it "exposes only the whitelisted settings, per section" do
    excerpt = parent_class.config.public_excerpt(**whitelist)

    expect(excerpt.keys).to eq(%i[db cache queue])
    expect(excerpt[:db].keys).to eq([:host])
    expect(excerpt[:cache].keys).to eq([:host])
    expect(excerpt[:queue].keys).to eq([:broker])
    expect(excerpt[:queue][:broker].keys).to eq([:url])

    expect(excerpt.to_s).not_to include("super-secret")
    expect(excerpt.to_s).not_to include("cache-secret")
    expect(excerpt.to_s).not_to include("broker-token")
    expect(excerpt).not_to have_key(:password)
  end

  it "reports the true config state through :default and :explicit sources" do
    excerpt = parent_class.config.public_excerpt(**whitelist)

    db_host = excerpt[:db][:host]
    cache_host = excerpt[:cache][:host]

    expect(db_host).to be_a(Dry::Configurable::Config::ExcerptEntry)
    expect(db_host.value).to eq("localhost")
    expect(db_host.source).to eq(:explicit)

    expect(cache_host.value).to eq("localhost")
    expect(cache_host.source).to eq(:default)

    expect(excerpt[:queue][:broker][:url].source).to eq(:default)
  end

  it "distinguishes an explicit value that equals the default string" do
    entry = parent_class.config.public_excerpt(db: [:host])[:db][:host]

    expect(entry.value).to eq(parent_class.config.db.host)
    expect(entry.source).to eq(:explicit)
    expect(parent_class.config.configured?(:db)).to be(false)
    expect(parent_class.config.db.configured?(:host)).to be(true)
  end

  it "keeps credentials available on the full config used inside the process" do
    parent_class.config.public_excerpt(**whitelist)

    expect(parent_class.config.db.password).to eq("super-secret")
    expect(parent_class.config.cache.password).to eq("cache-secret")
    expect(parent_class.config.queue.broker.token).to eq("broker-token")
  end

  it "returns a frozen, detached snapshot of mutable values" do
    excerpt = parent_class.config.public_excerpt(db: %i[host ports])
    ports_entry = excerpt[:db][:ports]

    expect(excerpt).to be_frozen
    expect(excerpt[:db]).to be_frozen
    expect(ports_entry.value).to eq([5432])
    expect(ports_entry.value).to be_frozen

    parent_class.config.db.ports << 6543

    expect(ports_entry.value).to eq([5432])
  end

  context "with a parent/child class hierarchy" do
    subject(:child_class) do
      Class.new(parent_class)
    end

    it "keeps an ancestor's explicit assignment explicit on the descendant" do
      excerpt = child_class.config.public_excerpt(**whitelist)

      expect(excerpt[:db][:host].source).to eq(:explicit)
      expect(excerpt[:cache][:host].source).to eq(:default)
    end

    it "preserves the earlier export as a point-in-time fact after the child is changed" do
      before_change = parent_class.config.public_excerpt(**whitelist)

      child_class.config.cache.host = "cache.internal"

      expect(before_change[:db][:host]).to have_attributes(
        value: "localhost", source: :explicit
      )
      expect(before_change[:cache][:host]).to have_attributes(
        value: "localhost", source: :default
      )

      after_change = child_class.config.public_excerpt(**whitelist)

      expect(after_change[:db][:host]).to have_attributes(
        value: "localhost", source: :explicit
      )
      expect(after_change[:cache][:host]).to have_attributes(
        value: "cache.internal", source: :explicit
      )

      # The parent's live config is untouched by the subclass change.
      expect(parent_class.config.cache.host).to eq("localhost")
      expect(parent_class.config.public_excerpt(cache: [:host])[:cache][:host].source)
        .to eq(:default)
    end
  end

  describe "whitelist validation" do
    it "raises for an unknown section" do
      expect { parent_class.config.public_excerpt(missing: [:host]) }
        .to raise_error(ArgumentError, /\+missing\+ is not a setting name/)
    end

    it "raises when a section is a leaf setting rather than a nested section" do
      klass = Class.new { extend Dry::Configurable; setting :flat, default: "x" }

      expect { klass.config.public_excerpt(flat: [:flat]) }
        .to raise_error(ArgumentError, /\+flat\+ is not a nested setting/)
    end

    it "raises for an unknown leaf within a section" do
      expect { parent_class.config.public_excerpt(db: [:nope]) }
        .to raise_error(ArgumentError, /\+nope\+ is not a setting name in section \+db\+/)
    end

    it "raises when a nested section is given a leaf array" do
      expect { parent_class.config.public_excerpt(queue: [:broker]) }
        .to raise_error(ArgumentError, /\+broker\+ is a nested setting in section \+queue\+/)
    end

    it "raises when a leaf section is given a whitelist hash" do
      expect { parent_class.config.public_excerpt(db: {host: []}) }
        .to raise_error(ArgumentError, /\+host\+ is not a nested setting/)
    end
  end
end
