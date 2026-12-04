# frozen_string_literal: true

require "spec_helper"

RSpec.describe "Object flag stable snapshots" do
  let(:windows) { ["01:00", "02:00"] }
  let(:shared_policy) { {"windows" => windows, "burst" => {"limit" => 10}} }
  let(:primary_config) { {"quota" => shared_policy, "fallback" => shared_policy} }
  let(:secondary_config) { {"quota" => shared_policy} }
  let(:flags) { {"primary" => primary_config, "secondary" => secondary_config} }
  let(:provider) { OpenFeature::SDK::Provider::InMemoryProvider.new(flags) }
  let(:client) { OpenFeature::SDK::Client.new(provider: provider) }

  def object_default
    {"quota" => {"windows" => ["99:00"], "burst" => {"limit" => 1}}}
  end

  it "keeps the existing Hash call returning a live object" do
    live = client.fetch_object_value(flag_key: "primary", default_value: {})

    expect(live).to be_a(Hash)
    expect(live).not_to be_frozen
    expect(live["quota"]).not_to be_frozen
    expect(live["quota"]["windows"]).not_to be_frozen
  end

  it "freezes one snapshot of the provider's value at every position without freezing the caller's objects" do
    snapshot = client.fetch_object_details(flag_key: "primary", default_value: object_default, stable: true)

    expect(snapshot).to be_frozen
    expect(snapshot.value).to be_frozen
    expect(snapshot.value["quota"]).to be_frozen
    expect(snapshot.value["quota"]["windows"]).to be_frozen
    expect(snapshot.value["quota"]["burst"]).to be_frozen
    expect(snapshot.value["quota"]["windows"]).to eq(["01:00", "02:00"])
    expect(snapshot.value["quota"]).to equal(snapshot.value["fallback"])
    expect(snapshot.value["quota"]["windows"]).to equal(snapshot.value["fallback"]["windows"])

    expect(primary_config).not_to be_frozen
    expect(primary_config["quota"]).not_to be_frozen
    expect(windows).not_to be_frozen
    expect(object_default).not_to be_frozen
    expect(object_default["quota"]["windows"]).not_to be_frozen
  end

  it "keeps the snapshot unchanged while ordinary business values follow later edits" do
    snapshot = client.fetch_object_details(flag_key: "primary", default_value: object_default, stable: true)
    live = client.fetch_object_value(flag_key: "secondary", default_value: {})

    expect(live["quota"]["windows"]).to equal(windows)
    live["quota"]["windows"] << "03:00"
    live["quota"]["burst"]["limit"] = 100

    expect(snapshot.value["quota"]["windows"]).to eq(["01:00", "02:00"])
    expect(snapshot.value["quota"]["burst"]["limit"]).to eq(10)
    expect(snapshot.value["fallback"]["windows"]).to eq(["01:00", "02:00"])

    expect(live["quota"]["windows"]).to eq(["01:00", "02:00", "03:00"])
    expect(live["quota"]["burst"]["limit"]).to eq(100)
    expect(windows).not_to be_frozen
    expect(shared_policy).not_to be_frozen
  end

  it "hands back the default that was actually adopted for a missing flag, frozen and unaliased" do
    caller_default = object_default
    fallback = client.fetch_object_details(flag_key: "missing", default_value: caller_default, stable: true)

    expect(fallback.error_code).to eq(OpenFeature::SDK::Provider::ErrorCode::FLAG_NOT_FOUND)
    expect(fallback.used_default?).to be(true)
    expect(fallback.value).to equal(fallback.default_value)
    expect(fallback.value).to be_frozen
    expect(fallback.value["quota"]["windows"]).to be_frozen
    expect(fallback.value["quota"]["windows"]).to eq(["99:00"])
    expect(fallback.default_value["quota"]["burst"]).to be_frozen

    expect(caller_default).not_to be_frozen
    expect(caller_default["quota"]).not_to be_frozen
    expect(caller_default["quota"]["windows"]).not_to be_frozen
  end

  it "copies a structure shared by the provider value and the adopted default once" do
    shared = ["01:00"]
    caller_default = {"windows" => shared, "quota" => {"windows" => shared}}
    flags["shared-default"] = {"windows" => shared, "quota" => {"windows" => shared}}
    provider = OpenFeature::SDK::Provider::InMemoryProvider.new(flags)
    client = OpenFeature::SDK::Client.new(provider: provider)

    details = client.fetch_object_details(flag_key: "shared-default", default_value: caller_default, stable: true)

    expect(details.value["windows"]).to equal(details.value["quota"]["windows"])
    expect(details.default_value["windows"]).to equal(details.default_value["quota"]["windows"])
    expect(shared).not_to be_frozen
  end

  it "marks a provider value that merely equals the default as not adopted" do
    flags["fresh"] = {"windows" => ["01:00"]}
    provider = OpenFeature::SDK::Provider::InMemoryProvider.new(flags)
    client = OpenFeature::SDK::Client.new(provider: provider)
    caller_default = {"windows" => ["01:00"]}

    details = client.fetch_object_details(flag_key: "fresh", default_value: caller_default, stable: true)

    expect(details.used_default?).to be(false)
    expect(details.value).not_to equal(details.default_value)
    expect(details.value).to eq(caller_default)
  end

  it "applies stable snapshots after the hook lifecycle" do
    captured = {}
    hook = Class.new do
      include OpenFeature::SDK::Hooks::Hook

      define_method(:initialize) { |seen| @seen = seen }
      define_method(:after) do |evaluation_details:, **|
        @seen[:value] = evaluation_details.value
        @seen[:default] = evaluation_details.default_value
      end
    end.new(captured)

    details = client.fetch_object_details(flag_key: "primary", default_value: object_default, hooks: [hook], stable: true)

    expect(details).to be_frozen
    expect(details.value).to be_frozen
    expect(details.value["quota"]["windows"]).to be_frozen
    expect(captured[:value]["quota"]["windows"]).not_to be_frozen
    expect(captured[:value]).not_to equal(details.value)
    expect(captured[:default]).to be_nil
    expect(details.default_value).to eq(object_default)
  end
end
