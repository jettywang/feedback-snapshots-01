# frozen_string_literal: true

require_relative "security_migration/version"
require_relative "security_migration/fingerprint"
require_relative "security_migration/source"
require_relative "security_migration/mapping"
require_relative "security_migration/document"
require_relative "security_migration/approval_ledger"
require_relative "security_migration/conflict"
require_relative "security_migration/decision"
require_relative "security_migration/resolution"
require_relative "security_migration/resolver"

# Security-key migration adapter: safely read legacy flat keys, confirm the new
# nested `security` keys, fall back on conflicts, and keep approval provenance
# across rollbacks.
module SecurityMigration
  class Error < StandardError; end
end
