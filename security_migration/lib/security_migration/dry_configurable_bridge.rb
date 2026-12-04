# frozen_string_literal: true

require "dry/configurable"

module SecurityMigration
  # Applies a resolved {Resolution} to a real Dry::Configurable host that
  # declares the new nested `security` subsection.
  #
  # Only the public Dry::Configurable DSL and `Config#update`/reader API are
  # used; the adapter core has no dependency on dry-configurable internals.
  module DryConfigurableBridge
    module_function

    # Build a fresh host class with the target hierarchy. Defaults are sourced
    # from the migration registry so the new subsection preserves the previous
    # program mode until an explicitly resolved value is applied.
    def build_host
      host = Class.new do
        extend Dry::Configurable
      end

      host.class_eval do
        setting :security do
          setting :tls do
            setting :min_version, default: Registry["security.tls.min_version"].default.dup
            setting :ciphers, default: Registry["security.tls.ciphers"].default.dup
          end

          setting :hsts do
            setting :enabled, default: Registry["security.hsts.enabled"].default
          end

          setting :session do
            setting :timeout_seconds, default: Registry["security.session.timeout_seconds"].default
          end
        end
      end

      host
    end

    # Push the resolved effective values into the new subsection and return the
    # host. Provenance/approval remain available on the {Resolution} object.
    def apply(host, resolution)
      host.config.update(resolution.nested_hash)
      host
    end

    def build_and_apply(resolution)
      apply(build_host, resolution)
    end
  end
end
