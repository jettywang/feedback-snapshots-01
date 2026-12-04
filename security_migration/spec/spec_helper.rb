# frozen_string_literal: true

require "security_migration"

begin
  require "security_migration/dry_configurable_bridge"
  DRY_CONFIGURABLE_AVAILABLE = true
rescue LoadError
  DRY_CONFIGURABLE_AVAILABLE = false
end

EXAMPLES_DIR = File.expand_path("../examples", __dir__)
CONFIGS_DIR = File.join(EXAMPLES_DIR, "configs")
LEDGER_PATH = File.join(EXAMPLES_DIR, "approvals", "security-approvals.json")

def load_ledger
  SecurityMigration::ApprovalLedger.load(LEDGER_PATH)
end

def resolve_fixture(name, ledger: load_ledger, **options)
  SecurityMigration::Resolver.new(ledger: ledger, **options)
    .resolve_file(File.join(CONFIGS_DIR, "#{name}.yml"))
end
