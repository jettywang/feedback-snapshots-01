require "test_helper"

require "representable/xml/public_output"

# Independent XML reader for the public-output acceptance scenario.
#
# It never asks Representable for names and never judges a field by its output
# prefix or by string spelling. A node is identified by the namespace URI the
# parsed document resolves for it (`node.namespace.href`), its local name and
# its position (element child versus attribute on the root). This is the check
# that a prefix switch or a default-namespace change cannot fool.
class UriXmlInspector
  Coordinate = Struct.new(:position, :uri, :local_name, :value, keyword_init: true)

  def initialize(xml)
    @document = Nokogiri::XML(xml)
    @root     = @document.root
    raise ArgumentError, "Public XML did not parse: #{@document.errors.map(&:message).join('; ')}" if @root.nil?
  end

  attr_reader :document, :root

  def namespace_uri(node)
    node.namespace&.href
  end

  def elements(uri, local_name)
    @root.xpath(".//*").select { |node| node.name == local_name && namespace_uri(node) == uri }
  end

  def attributes(uri, local_name)
    @root.attribute_nodes.select { |attr| attr.name == local_name && namespace_uri(attr) == uri }
  end

  def root_attributes_named(local_name)
    @root.attribute_nodes.select { |attr| attr.name == local_name }
  end

  def declared_namespace_uris
    @root.namespace_definitions.map(&:href)
  end

  def coordinates
    list = @root.xpath(".//*").map do |node|
      Coordinate.new(position: :element, uri: namespace_uri(node), local_name: node.name, value: node.text)
    end

    @root.attribute_nodes.each do |attr|
      list << Coordinate.new(position: :attribute, uri: namespace_uri(attr), local_name: attr.name, value: attr.value)
    end

    list
  end

  # Verifies the approved contract and returns every problem as a human-readable
  # string that names the exact outgoing coordinate `{uri}local (position)`.
  def public_contract_problems(expected:, absent_coordinates:, secret_values:)
    problems = []

    expected.each do |expectation|
      nodes = fetch(expectation)
      label = coordinate_label(expectation)

      if nodes.empty?
        problems << "missing approved #{label}: expected the original value #{expectation[:value].inspect} on the outgoing #{expectation[:position]}"
      elsif nodes.size > 1
        problems << "ambiguous approved #{label}: expected one field definition #{expectation[:field].inspect}, found #{nodes.size} nodes with values #{nodes.map { |node| node_value(node, expectation[:position]) }.inspect}"
      elsif node_value(nodes.first, expectation[:position]) != expectation[:value]
        actual = node_value(nodes.first, expectation[:position])
        problems << "value changed at #{label}: expected #{expectation[:value].inspect}, got #{actual.inspect}"
      end
    end

    absent_coordinates.each do |coordinate|
      nodes = fetch(coordinate)
      next if nodes.empty?

      values = nodes.map { |node| node_value(node, coordinate[:position]) }
      problems << "forbidden coordinate #{coordinate_label(coordinate)} leaked from a non-approved definition: #{values.inspect}"
    end

    secret_values.each do |secret|
      coordinates.each do |coordinate|
        next unless coordinate.value == secret

        problems << "secret value #{secret.inspect} found at actual outgoing node #{coordinate.position} {#{coordinate.uri}}#{coordinate.local_name}"
      end
    end

    problems
  end

  def coordinate_label(coordinate)
    "{#{coordinate[:uri]}}#{coordinate[:local]} (#{coordinate[:position]})"
  end

  private

  def fetch(coordinate)
    if coordinate[:position] == :attribute
      attributes(coordinate[:uri], coordinate[:local])
    else
      elements(coordinate[:uri], coordinate[:local])
    end
  end

  def node_value(node, position)
    position == :attribute ? node.value : node.text
  end
end

class XmlPublicOutputTest < Minitest::Spec
  NS_A = "https://cooperation.example/ns/partner-a"
  NS_B = "https://cooperation.example/ns/partner-b"

  ALLOWED_ELEMENT_VALUE   = "A-ELEMENT-CODE-PUBLIC-001"
  OTHER_DEFINITION_VALUE  = "A-ELEMENT-CODE-OTHER-DEFINITION-002"
  ALLOWED_ATTRIBUTE_VALUE = "B-ATTRIBUTE-CODE-PUBLIC-003"
  DENIED_B_ELEMENT_VALUE  = "B-ELEMENT-CODE-SECRET-004"
  DENIED_NOTE_VALUE       = "A-ELEMENT-NOTE-SECRET-005"

  Document = Struct.new(
    :pub_element_code,
    :other_element_code,
    :pub_attribute_code,
    :secret_element_code,
    :secret_note
  )

  # Two partners may spell the same URIs with their own prefixes. In the second
  # profile NS_A is moved to the default namespace instead of a prefix.
  PREFIX_PROFILES = {
    partner_prefixed: { NS_A => "acme", NS_B => "ledger" },
    partner_default:  { NS_A => nil,   NS_B => "partner_b" }
  }.freeze

  EXPECTED_PUBLIC = [
    { field: :pub_element_code, position: :element,   uri: NS_A, local: "code", value: ALLOWED_ELEMENT_VALUE },
    { field: :pub_attribute_code, position: :attribute, uri: NS_B, local: "code", value: ALLOWED_ATTRIBUTE_VALUE }
  ].freeze

  ABSENT_PUBLIC_COORDINATES = [
    { position: :element,   uri: NS_B, local: "code" },  # same local name as the approved element, other URI/position
    { position: :attribute, uri: NS_A, local: "code" },  # same local name as the approved attribute, other URI
    { position: :element,   uri: NS_A, local: "note" }   # ordinary non-approved field
  ].freeze

  SECRET_VALUES = [OTHER_DEFINITION_VALUE, DENIED_B_ELEMENT_VALUE, DENIED_NOTE_VALUE].freeze

  let(:document) do
    Document.new(
      ALLOWED_ELEMENT_VALUE,
      OTHER_DEFINITION_VALUE,
      ALLOWED_ATTRIBUTE_VALUE,
      DENIED_B_ELEMENT_VALUE,
      DENIED_NOTE_VALUE
    )
  end

  def build_representer(profile, policy: nil)
    ns_a = NS_A
    ns_b = NS_B

    Class.new(Representable::Decorator) do
      feature Representable::XML
      feature Representable::XML::Namespace
      feature Representable::XML::PublicOutput

      namespace ns_a

      profile.each do |uri, prefix|
        namespace_def(prefix ? { prefix.to_s => uri } : { nil => uri })
      end

      if policy
        public_output policy
      else
        public_output do
          allow field: :pub_element_code, position: :element,   uri: ns_a
          allow field: :pub_attribute_code, position: :attribute, uri: ns_b
        end
      end

      # Four definitions render the same local name `code`; the fifth is an
      # ordinary element with another local name. Approval never shares by local
      # spelling: each rule pins URI + node position + the Ruby field definition.
      property :pub_element_code,   as: "code", namespace: ns_a
      property :other_element_code, as: "code", namespace: ns_a
      property :pub_attribute_code, as: "code", attribute: true, namespace: ns_b
      property :secret_element_code, as: "code", namespace: ns_b
      property :secret_note,         as: "note", namespace: ns_a
    end
  end

  PREFIX_PROFILES.each do |profile_name, profile|
    it "releases exactly the approved URI/position/definition items for #{profile_name} prefixes" do
      representer = build_representer(profile).new(document)

      public_xml = representer.to_public_xml
      reader     = UriXmlInspector.new(public_xml)

      problems = reader.public_contract_problems(
        expected: EXPECTED_PUBLIC,
        absent_coordinates: ABSENT_PUBLIC_COORDINATES,
        secret_values: SECRET_VALUES
      )
      assert_empty problems, "public XML does not match the approved table:\n#{problems.join("\n")}"

      # Both namespace URIs are declared on the root even though their prefix
      # spelling differs between partners.
      assert_includes reader.declared_namespace_uris, NS_A
      assert_includes reader.declared_namespace_uris, NS_B

      # Position is physically verified: the approved NS_B `code` is an attribute
      # of the root, while the approved NS_A `code` is an element child.
      approved_attr = reader.attributes(NS_B, "code")
      assert_equal 1, approved_attr.size
      assert_equal ALLOWED_ATTRIBUTE_VALUE, approved_attr.first.value
      assert_equal reader.root, approved_attr.first.parent

      approved_element = reader.elements(NS_A, "code")
      assert_equal 1, approved_element.size
      assert_equal ALLOWED_ELEMENT_VALUE, approved_element.first.text
      assert_equal reader.root, approved_element.first.parent
    end

    it "keeps the raw internal XML complete and independent of the public setting for #{profile_name}" do
      representer = build_representer(profile).new(document)

      raw_xml = representer.to_xml
      reader  = UriXmlInspector.new(raw_xml)

      # Every original value survives in the internal document.
      [
        ALLOWED_ELEMENT_VALUE,
        OTHER_DEFINITION_VALUE,
        ALLOWED_ATTRIBUTE_VALUE,
        DENIED_B_ELEMENT_VALUE,
        DENIED_NOTE_VALUE
      ].each { |value| assert_includes raw_xml, value }

      # Two distinct definitions in NS_A render two `code` elements.
      a_code_elements = reader.elements(NS_A, "code")
      assert_equal 2, a_code_elements.size
      assert_equal [ALLOWED_ELEMENT_VALUE, OTHER_DEFINITION_VALUE].sort,
                   a_code_elements.map(&:text).sort

      # The denied NS_B element and the denied NS_A note are present internally.
      b_code_elements = reader.elements(NS_B, "code")
      assert_equal 1, b_code_elements.size
      assert_equal DENIED_B_ELEMENT_VALUE, b_code_elements.first.text

      note_elements = reader.elements(NS_A, "note")
      assert_equal 1, note_elements.size
      assert_equal DENIED_NOTE_VALUE, note_elements.first.text

      # The stock internal convention writes XML attributes without a prefix
      # (unprefixed attributes are not in the default namespace), so the raw
      # attribute is located by local name on the root and carries its value.
      raw_code_attributes = reader.root_attributes_named("code")
      assert_equal 1, raw_code_attributes.size
      assert_equal ALLOWED_ATTRIBUTE_VALUE, raw_code_attributes.first.value
      assert_nil raw_code_attributes.first.namespace

      # Explicitly turning the public flag off renders the unchanged internal XML.
      assert_equal raw_xml, representer.to_xml(public: false)
    end
  end

  it "accepts the public convention through to_xml(public: true) and a Policy object" do
    profile = PREFIX_PROFILES[:partner_prefixed]
    representer = build_representer(profile).new(document)

    assert_equal representer.to_public_xml, representer.to_xml(public: true)

    ad_hoc_policy = Representable::XML::PublicOutput::Policy.new([
      { field: :other_element_code, uri: NS_A, position: :element }
    ])

    ad_hoc_xml = representer.to_xml(public: ad_hoc_policy)
    reader = UriXmlInspector.new(ad_hoc_xml)

    assert_equal [OTHER_DEFINITION_VALUE], reader.elements(NS_A, "code").map(&:text)
    assert_empty reader.attributes(NS_B, "code")
    refute_includes ad_hoc_xml, ALLOWED_ELEMENT_VALUE
    refute_includes ad_hoc_xml, DENIED_B_ELEMENT_VALUE

    # A single rule descriptor hash is accepted as an ad-hoc table too.
    hash_policy_xml = representer.to_xml(public: {
      field: :pub_attribute_code, uri: NS_B, position: :attribute
    })
    hash_reader = UriXmlInspector.new(hash_policy_xml)
    assert_equal [ALLOWED_ATTRIBUTE_VALUE], hash_reader.attributes(NS_B, "code").map(&:value)
    assert_empty hash_reader.elements(NS_A, "code")
  end

  it "switches prefixes and the default namespace on one class while keeping URI-based approvals" do
    klass = build_representer(PREFIX_PROFILES[:partner_prefixed])
    representer = klass.new(document)

    first_public = representer.to_public_xml
    first_reader = UriXmlInspector.new(first_public)
    assert_empty first_reader.public_contract_problems(
      expected: EXPECTED_PUBLIC,
      absent_coordinates: ABSENT_PUBLIC_COORDINATES,
      secret_values: SECRET_VALUES
    )
    assert_includes first_public, "acme:code"
    assert_includes first_public, "ledger:code="

    # The same representer class now serves a partner that spells NS_A as the
    # default namespace and NS_B with a different prefix. The approval table is
    # keyed by URI/position/definition and must not follow the spelling change.
    mappings = klass.representable_attrs.options[:namespace_mappings]
    mappings.clear
    mappings[NS_A] = nil
    mappings[NS_B] = :partner_b

    second_public = representer.to_public_xml
    second_reader = UriXmlInspector.new(second_public)
    assert_empty second_reader.public_contract_problems(
      expected: EXPECTED_PUBLIC,
      absent_coordinates: ABSENT_PUBLIC_COORDINATES,
      secret_values: SECRET_VALUES
    )

    assert_includes second_public, %{xmlns="#{NS_A}"}
    assert_includes second_public, "partner_b:code="
    refute_includes second_public, "acme:"
    refute_includes second_public, "ledger:"

    assert_equal ALLOWED_ELEMENT_VALUE, second_reader.elements(NS_A, "code").first.text
    assert_equal ALLOWED_ATTRIBUTE_VALUE, second_reader.attributes(NS_B, "code").first.value

    # The raw/internal document under the new spelling still carries every field.
    raw_after_switch = representer.to_xml
    raw_reader = UriXmlInspector.new(raw_after_switch)
    assert_includes raw_after_switch, DENIED_B_ELEMENT_VALUE
    assert_equal 1, raw_reader.elements(NS_B, "code").size
    assert_equal DENIED_B_ELEMENT_VALUE, raw_reader.elements(NS_B, "code").first.text
  end

  it "keeps public and raw renders stable when interleaved on the cached representer" do
    representer = build_representer(PREFIX_PROFILES[:partner_prefixed]).new(document)

    first_raw   = representer.to_xml
    first_public = representer.to_public_xml
    second_raw  = representer.to_xml
    second_public = representer.to_public_xml

    assert_equal first_raw, second_raw
    assert_equal first_public, second_public
    assert_includes second_raw, DENIED_B_ELEMENT_VALUE
    refute_includes second_public, DENIED_B_ELEMENT_VALUE
  end

  it "does not let the public option change plain Hash/JSON output of the same model fields" do
    json_like = Class.new(Representable::Decorator) do
      feature Representable::Hash

      property :pub_element_code
      property :other_element_code
      property :pub_attribute_code
      property :secret_element_code
      property :secret_note
    end

    representer = json_like.new(document)

    hash = representer.to_hash
    assert_equal ALLOWED_ELEMENT_VALUE, hash["pub_element_code"]
    assert_equal OTHER_DEFINITION_VALUE, hash["other_element_code"]
    assert_equal ALLOWED_ATTRIBUTE_VALUE, hash["pub_attribute_code"]
    assert_equal DENIED_B_ELEMENT_VALUE, hash["secret_element_code"]
    assert_equal DENIED_NOTE_VALUE, hash["secret_note"]

    # The public-output setting is XML-only and must be inert on the Hash/JSON exit.
    assert_equal hash, representer.to_hash(public: true)
    assert_equal hash, representer.to_hash(
      public: Representable::XML::PublicOutput::Policy.new(EXPECTED_PUBLIC)
    )
  end

  it "pinpoints the actual outgoing item when selection is based only on prefix or local spelling" do
    # Stand-in for a naive implementation that selects every node whose local
    # name is `code` (string spelling), ignoring URI and element/attribute
    # position. This is what the raw default-namespace profile looks like after
    # such a filter: both NS_A definitions and the NS_B element go out.
    naive_spelling_xml = <<~XML
      <doc xmlns="#{NS_A}" xmlns:partner_b="#{NS_B}">
        <code>#{ALLOWED_ELEMENT_VALUE}</code>
        <code>#{OTHER_DEFINITION_VALUE}</code>
        <partner_b:code>#{DENIED_B_ELEMENT_VALUE}</partner_b:code>
      </doc>
    XML

    problems = UriXmlInspector.new(naive_spelling_xml).public_contract_problems(
      expected: EXPECTED_PUBLIC,
      absent_coordinates: ABSENT_PUBLIC_COORDINATES,
      secret_values: SECRET_VALUES
    )

    joined = problems.join("\n")
    # The report must locate the real leaked node by URI and position rather
    # than complaining about an abstract field name.
    assert_match(/\{#{Regexp.escape(NS_B)}\}code \(element\)/, joined)
    assert_match(/#{Regexp.escape(DENIED_B_ELEMENT_VALUE)}/, joined)
    assert_match(/\{#{Regexp.escape(NS_B)}\}code \(attribute\)/, joined)
    assert_match(/expected one field definition/, joined)

    # Stand-in for a naive implementation that trusts the partner-alpha prefix
    # spelling. Under the default-namespace profile the approved NS_A element
    # is a bare `code` (its URI still resolves to NS_A), so the prefix-locked
    # selection emits the wrong prefixed NS_B node instead.
    naive_prefix_xml = <<~XML
      <doc xmlns="#{NS_A}" xmlns:partner_b="#{NS_B}">
        <partner_b:code>#{DENIED_B_ELEMENT_VALUE}</partner_b:code>
      </doc>
    XML

    prefix_problems = UriXmlInspector.new(naive_prefix_xml).public_contract_problems(
      expected: EXPECTED_PUBLIC,
      absent_coordinates: ABSENT_PUBLIC_COORDINATES,
      secret_values: SECRET_VALUES
    )
    prefix_joined = prefix_problems.join("\n")

    assert_match(/missing approved \{#{Regexp.escape(NS_A)}\}code \(element\)/, prefix_joined)
    assert_match(/forbidden coordinate \{#{Regexp.escape(NS_B)}\}code \(element\) leaked/, prefix_joined)
  end

  it "matches approval rules by URI, position and definition rather than shared local names" do
    fake_binding = Struct.new(:name, :namespace_uri, :attribute_flag) do
      def [](key)
        case key
        when :namespace then namespace_uri
        when :attribute then attribute_flag
        end
      end
    end

    rule = Representable::XML::PublicOutput::Rule.new(
      field: :pub_element_code, uri: NS_A, position: :element
    )

    approved_element = fake_binding.new("pub_element_code", NS_A, nil)
    assert rule.matches?(approved_element)

    # Same local spelling `code` and same URI but an attribute position: no share.
    same_uri_attribute = fake_binding.new("pub_attribute_code", NS_A, true)
    refute rule.matches?(same_uri_attribute)

    # Same position and local-name context but a different URI: no share.
    other_uri_element = fake_binding.new("secret_element_code", NS_B, nil)
    refute rule.matches?(other_uri_element)

    # Same URI and position but a different field definition: no share.
    other_definition = fake_binding.new("other_element_code", NS_A, nil)
    refute rule.matches?(other_definition)

    attribute_rule = Representable::XML::PublicOutput::Rule.new(
      field: :pub_attribute_code, uri: NS_B, position: :attribute
    )
    assert attribute_rule.matches?(fake_binding.new("pub_attribute_code", NS_B, true))
  end
end
