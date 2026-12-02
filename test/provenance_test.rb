require "test_helper"
require "json"
require "nokogiri"
require "yaml"

class ProvenanceTest < Minitest::Spec
  Response  = Struct.new(:title, :label, :meta, :provider)
  Provider  = Struct.new(:name, :internal)
  Payload   = Struct.new(:title, :label, :meta, :provider)

  class ProviderRepresenter < Representable::Decorator
    include Representable::Hash

    property :name
    property :internal, readable: false
  end

  class XmlProviderRepresenter < Representable::Decorator
    include Representable::XML

    self.representation_wrap = :provider
    property :name
  end

  class DocumentedRepresenter < Representable::Decorator
    include Representable::Hash

    property :title,
             getter: ->(*) { "line" },
             render_filter: ->(value, *) { value.upcase }
    property :label
    property :meta, default: {"kind" => "static"}
    property :provider, decorator: ProviderRepresenter
  end

  class DefaultedRepresenter < Representable::Decorator
    include Representable::Hash

    property :title, default: "LINE"
    property :label, default: "note"
    property :meta, default: {"kind" => "static"}
    property :provider, decorator: ProviderRepresenter
  end

  class XmlDocumentedRepresenter < Representable::Decorator
    include Representable::XML

    self.representation_wrap = :payload
    property :title, getter: ->(*) { "line" }, render_filter: ->(value, *) { value.upcase }
    property :label
    property :meta, default: {"kind" => "static"}
    property :provider, decorator: XmlProviderRepresenter
  end

  class YamlProviderRepresenter < Representable::Decorator
    include Representable::YAML

    property :name
  end

  class YamlDocumentedRepresenter < Representable::Decorator
    include Representable::YAML

    self.representation_wrap = :payload
    property :title, getter: ->(*) { "line" }, render_filter: ->(value, *) { value.upcase }
    property :label
    property :meta, default: {"kind" => "static"}
    property :provider, decorator: YamlProviderRepresenter
  end

  class WrappedRepresenter < Representable::Decorator
    include Representable::Hash

    self.representation_wrap = :payload
    property :title, default: "LINE"
    property :label, default: "note"
    property :meta, default: {"kind" => "static"}
  end

  # Records every access so we can assert the dossier never calls a getter.
  class Audited
    attr_reader :calls

    def initialize(title:, label:, meta:, provider:)
      @title, @label, @meta, @provider = title, label, meta, provider
      @calls = []
    end

    attr_reader :title, :label, :meta, :provider

    def title
      @calls << :title
      @title
    end

    def label
      @calls << :label
      @label
    end

    def meta
      @calls << :meta
      @meta
    end

    def provider
      @calls << :provider
      @provider
    end
  end

  def render_with_dossier(representer, object)
    dossier = Representable::Provenance.dossier
    document = representer.new(object).to_hash(provenance: dossier, wrap: false)
    [document, dossier]
  end

  it "returns the normal document when no dossier is requested" do
    payload = Response.new("abc", "note", {"kind" => "static"}, Provider.new("ACME", "secret"))
    # A non-skipable value from the target object wins over :default.
    _(DefaultedRepresenter.new(payload).to_hash(wrap: false)).must_equal(
      "title" => "abc", "label" => "note", "meta" => {"kind" => "static"},
      "provider" => {"name" => "ACME"}
    )
  end

  it "records the declaration and the real getter for every field" do
    object = Payload.new("abc", "note", {"kind" => "static"}, Provider.new("ACME", "secret"))
    document, dossier = render_with_dossier(DocumentedRepresenter, object)

    _(document).must_equal(
      "title" => "LINE", "label" => "note", "meta" => {"kind" => "static"},
      "provider" => {"name" => "ACME"}
    )

    title = dossier.entries_for(["title"]).first
    _(title.source).must_equal :transform
    _(title.raw).must_equal "line"
    _(title.value).must_equal "LINE"
    _(title.transformed).must_equal true
    _(title.declaration[:owner]).must_equal "ProvenanceTest::DocumentedRepresenter"
    _(title.declaration[:file]).must_match(/provenance_test\.rb$/)
    _(title.getter[:kind]).must_equal :proc
    _(File.basename(title.getter[:file])).must_equal "provenance_test.rb"
    _(title.steps.map(&:name)).must_include "RenderFilter"

    provider = dossier.entries_for(["provider"]).first
    _(provider.source).must_equal :nested
    _(provider.steps.map(&:name)).must_include "Serialize"

    nested = dossier.entries_for(["provider", "name"]).first
    _(nested.source).must_equal :getter
    _(nested.getter[:name]).must_equal "name"
    _(nested.declaration[:owner]).must_equal "ProvenanceTest::ProviderRepresenter"

    # A readable: false property never enters the rendered output; it is still
    # recorded as skipped so the response can be explained.
    internal = dossier.entries_for(["provider", "internal"]).first
    _(internal.source).must_equal :skipped
    _(document["provider"].keys).must_equal ["name"]
  end

  it "marks a readable: false property as skipped when it is processed" do
    representer = Class.new(Representable::Decorator) do
      include Representable::Hash

      property :name
      property :secret, readable: false
    end

    object = Struct.new(:name, :secret).new("ACME", "hunter2")
    document, dossier = render_with_dossier(representer, object)

    _(document).must_equal("name" => "ACME")
    secret = dossier["secret"]
    _(secret.source).must_equal :skipped
    _(secret.skipped).must_equal "Stop"
  end

  it "does not call a getter a second time while building the dossier" do
    provider = Struct.new(:name, :internal).new("ACME", "secret")

    audited = Audited.new(
      title: "abc", label: "note", meta: {"kind" => "static"}, provider: provider
    )

    representer = Class.new(Representable::Decorator) do
      include Representable::Hash

      property :title, render_filter: ->(value, *) { value.upcase }
      property :label
      property :meta
      property :provider, decorator: ProviderRepresenter
    end

    document, dossier = render_with_dossier(representer, audited)

    _(audited.calls).must_equal %i[title label meta provider]
    _(dossier.entries.size).must_equal 6
    # Five value getters: title, label, meta, provider and provider.name.
    _(dossier.getter_calls).must_equal 5
    _(document["title"]).must_equal "ABC"
  end

  it "compares two identical responses with different sources" do
    left = Payload.new("abc", "note", {"kind" => "static"}, Provider.new("ACME", "secret"))
    right = Payload.new(nil, nil, nil, Provider.new("ACME", "secret"))

    left_document, left_dossier = render_with_dossier(DocumentedRepresenter, left)
    right_document, right_dossier = render_with_dossier(DefaultedRepresenter, right)

    _(left_document).must_equal right_document

    comparison = left_dossier.compare(right_dossier)
    _(comparison.documents_equal?).must_equal true
    _(comparison.differing_fields).must_equal [["title"], ["label"], ["meta"]]

    _(left_dossier.entries_for(["title"]).first.source).must_equal :transform
    _(right_dossier.entries_for(["title"]).first.source).must_equal :default
    _(right_dossier.entries_for(["title"]).first.defaulted).must_equal true

    _(left_dossier.entries_for(["label"]).first.source).must_equal :getter
    _(right_dossier.entries_for(["label"]).first.source).must_equal :default

    _(left_dossier.entries_for(["meta"]).first.source).must_equal :getter
    _(right_dossier.entries_for(["meta"]).first.source).must_equal :default

    _(comparison.undetermined_counts).must_equal(left: 0, right: 0)
  end

  it "reports how many fields cannot be attributed when two declarations write the same key" do
    representer = Class.new(Representable::Decorator) do
      include Representable::Hash

      property :name
      property :alias_name, as: :name
    end

    object = Struct.new(:name, :alias_name).new("ACME", "ACME")
    document, dossier = render_with_dossier(representer, object)

    _(document).must_equal("name" => "ACME")
    _(dossier.undetermined_fields).must_equal [["name"]]
    _(dossier.undetermined_count).must_equal 1
    _(dossier.entries_for(["name"]).map(&:attribution)).must_equal [:ambiguous, :ambiguous]
    _(dossier.entries_for(["name"]).map(&:collision)).must_equal [true, true]
  end

  it "records XML and YAML output through the same dossier" do
    provider = Provider.new("ACME", "secret")
    payload  = Payload.new("abc", "note", {"kind" => "static"}, provider)

    xml_dossier = Representable::Provenance.dossier
    xml = XmlDocumentedRepresenter.new(payload).to_xml(provenance: xml_dossier)

    _(xml).must_include "<title>LINE</title>"
    _(xml_dossier.entries_for(["provider", "name"]).first.source).must_equal :getter
    _(xml_dossier.document).must_equal xml

    yaml_dossier = Representable::Provenance.dossier
    yaml = YamlDocumentedRepresenter.new(payload).to_yaml(provenance: yaml_dossier)

    _(YAML.safe_load(yaml)).must_equal(
      "title" => "LINE", "label" => "note", "meta" => {"kind" => "static"}.to_s,
      "provider" => {"name" => "ACME"}
    )
    _(yaml_dossier.entries_for(["title"]).first.source).must_equal :transform
    _(yaml_dossier.document).must_equal yaml
  end

  it "reports a writer that produced no attributable document change" do
    representer = Class.new(Representable::Decorator) do
      include Representable::Hash

      property :name
      property :nickname, writer: ->(options) { options[:doc]["first"] = 1; options[:doc]["second"] = 2 }
    end

    object = Struct.new(:name, :nickname).new("ACME", "acme")
    document, dossier = render_with_dossier(representer, object)

    _(document).must_equal("name" => "ACME", "first" => 1, "second" => 2)
    writer = dossier["nickname"]
    _(writer.source).must_equal :undetermined
    _(writer.note).must_match(/writer changed 2/)
    _(writer.steps.map(&:name)).must_include "Writer"
    _(dossier.undetermined_count).must_equal 1
  end

  it "attributes a writer that changes exactly one document key" do
    representer = Class.new(Representable::Decorator) do
      include Representable::Hash

      property :name
      property :nickname, writer: ->(options) { options[:doc]["alias"] = "ACME" }
    end

    object = Struct.new(:name, :nickname).new("ACME", "acme")
    document, dossier = render_with_dossier(representer, object)

    _(document).must_equal("name" => "ACME", "alias" => "ACME")
    writer = dossier["nickname"]
    _(writer.source).must_equal :writer
    _(writer.as).must_equal "alias"
    _(writer.written).must_equal "ACME"
    _(dossier.undetermined_count).must_equal 0
  end

  it "does not leak dossier state when the same representer instance renders again" do
    representer = WrappedRepresenter.new(Response.new)
    first = Representable::Provenance.dossier
    representer.to_hash(provenance: first)

    second = Representable::Provenance.dossier
    document = representer.to_hash(provenance: second)

    _(second.finished?).must_equal true
    _(second.document).must_equal document
    _(second.entries.size).must_equal first.entries.size
    _(second.entries.map(&:write_sequence)).must_equal second.entries.map.with_index(1) { |_, i| i }
  end

  it "keeps the outer document when a wrap is configured" do
    dossier = Representable::Provenance.dossier
    document = WrappedRepresenter.new(Response.new).to_hash(provenance: dossier)

    _(document).must_equal("payload" => {"title" => "LINE", "label" => "note", "meta" => {"kind" => "static"}})
    _(dossier.document).must_equal document
    _(dossier.wrap).must_equal "payload"
    _(dossier.finished?).must_equal true
  end
end
