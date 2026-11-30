# frozen_string_literal: true

require 'lograge/request_store'

describe Lograge::RequestStore do
  before { ::RequestStore.clear! }
  after { ::RequestStore.clear! }

  describe '.permitted_keys' do
    it 'only exposes the two request fragments Lograge is allowed to hold' do
      expect(described_class.permitted_keys).to eq(%i[
        lograge_location
        lograge_unpermitted_params
      ])
      expect(described_class::PERMITTED_KEYS).to be_frozen
    end
  end

  describe 'writing and reading permitted keys' do
    it 'stores values under the Lograge namespace' do
      described_class[:lograge_location] = 'http://example.com'

      expect(described_class[:lograge_location]).to eq('http://example.com')
      expect(::RequestStore.store).not_to have_key(:lograge_location)
      expect(::RequestStore.store[:lograge_request_store]).to eq(lograge_location: 'http://example.com')
    end

    it 'supports fetch with a default block' do
      described_class[:lograge_unpermitted_params] = %w[a]
      expect(described_class.fetch(:lograge_unpermitted_params) { :unused }).to eq(%w[a])
      expect(described_class.fetch(:lograge_location) { 'fallback' }).to eq('fallback')
    end

    it 'supports key?, delete and empty?' do
      expect(described_class).to be_empty
      described_class[:lograge_location] = 'x'
      expect(described_class).not_to be_empty
      expect(described_class.key?(:lograge_location)).to be(true)

      described_class.delete(:lograge_location)
      expect(described_class.key?(:lograge_location)).to be(false)
      expect(described_class).to be_empty
    end
  end

  describe 'the allow list' do
    it 'rejects unknown writes and reads' do
      expect { described_class[:secret] = 'value' }.to raise_error(ArgumentError, /:secret/)
      expect { described_class[:secret] }.to raise_error(ArgumentError)
      expect { described_class.fetch(:secret) { 1 } }.to raise_error(ArgumentError)
      expect { described_class.key?(:secret) }.to raise_error(ArgumentError)
      expect { described_class.delete(:secret) }.to raise_error(ArgumentError)
    end
  end

  describe '.scrub!' do
    before do
      described_class[:lograge_location] = 'http://example.com?token=secret'
      described_class[:lograge_unpermitted_params] = %w[password]
      ::RequestStore.store[:app_owned] = 'kept'
    end

    it 'returns the held keys and removes every Lograge value' do
      discarded = described_class.scrub!

      expect(discarded).to match_array(%i[lograge_location lograge_unpermitted_params])
      expect(described_class).to be_empty
      expect(described_class.keys).to eq([])
      expect(described_class[:lograge_location]).to be_nil
    end

    it 'leaves application-owned data in the surrounding request store intact' do
      described_class.scrub!

      expect(::RequestStore.store[:app_owned]).to eq('kept')
    end

    it 'is idempotent and reports nothing on a second call' do
      expect(described_class.scrub!).to match_array(%i[lograge_location lograge_unpermitted_params])
      expect(described_class.scrub!).to eq([])
    end
  end
end
