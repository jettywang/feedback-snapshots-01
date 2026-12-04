# frozen_string_literal: true

module SecurityMigration
  # Describes one security setting moving from a legacy flat key into the new
  # nested `security` subsection.
  #
  # The `default` is the configuration mode the normal program used before the
  # hierarchy change. Migration must preserve it unless an explicitly set and
  # approved value says otherwise.
  class KeyMapping
    attr_reader :canonical_path, :legacy_keys, :default, :label, :description

    def initialize(canonical:, legacy:, default:, label:, description: nil)
      @canonical_path = Array(canonical).map(&:to_s).freeze
      @legacy_keys = Array(legacy).map(&:to_s).freeze
      @default = deep_freeze(default)
      @label = label
      @description = description
      freeze
    end

    # Dotted canonical key, e.g. `security.tls.min_version`.
    def canonical_key
      @canonical_path.join(".")
    end

    def primary_legacy_key
      @legacy_keys.first
    end

    # Every key path that denotes this same setting across hierarchies. The
    # approval ledger anchors grants to `canonical_key` and may register them
    # against any member of this family.
    def key_family
      [canonical_key, *@legacy_keys].freeze
    end

    # Symbol segments suitable for Dry::Configurable nested access.
    def nested_path
      @canonical_path.map(&:to_sym)
    end

    private

    def deep_freeze(value)
      case value
      when Hash
        value.each_value { |item| deep_freeze(item) }
        value.freeze
      when Array
        value.each { |item| deep_freeze(item) }
        value.freeze
      else
        value
      end
    end
  end

  # The security items covered by this rollout. Each service upgrades on its own
  # schedule, so the adapter must understand both the old flat keys and the new
  # subsection for every item.
  module Registry
    module_function

    def mappings
      @mappings ||= build.freeze
    end

    def [](canonical_key)
      key = canonical_key.to_s
      mappings.find { |mapping| mapping.canonical_key == key }
    end

    def build
      [
        KeyMapping.new(
          canonical: %w[security tls min_version],
          legacy: %w[tls_min_version],
          default: "TLSv1.2",
          label: "TLS 最低协议版本",
          description: "tls_min_version → security.tls.min_version"
        ),
        KeyMapping.new(
          canonical: %w[security tls ciphers],
          legacy: %w[tls_ciphers],
          default: [
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES128-GCM-SHA256"
          ],
          label: "允许的 TLS 加密套件",
          description: "tls_ciphers → security.tls.ciphers"
        ),
        KeyMapping.new(
          canonical: %w[security hsts enabled],
          legacy: %w[hsts_enabled],
          default: false,
          label: "HSTS 严格传输安全",
          description: "hsts_enabled → security.hsts.enabled"
        ),
        KeyMapping.new(
          canonical: %w[security session timeout_seconds],
          legacy: %w[session_timeout_seconds],
          default: 1800,
          label: "会话超时（秒）",
          description: "session_timeout_seconds → security.session.timeout_seconds"
        )
      ]
    end
  end
end
