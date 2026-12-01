# frozen_string_literal: true

# Offline acceptance harness for PaperTrail's optional visibility policy.
#
# It builds two controlled histories in a throwaway SQLite database:
#
#   Group A  versions where only the restricted field `secret_note` changed
#   Group B  versions where only public fields changed
#
# It then compares three views:
#
#   1. internal (no policy)          all fields and all predicates are usable
#   2. partner (restricted)          restricted output hidden, restricted
#                                    predicates return deterministic zero
#   3. archivist (authorized value)  one restricted value is usable in
#                                    `from` / `to` queries, while existence
#                                    checks remain suppressed
#
# Both a JSON `object_changes` column and a serialized (text) column are
# exercised so the policy cannot diverge between storage types.
#
# Usage:
#   ruby .feedback/disclosure/visibility_demo.rb
#
# No external service is contacted and no application data is touched.

require "json"
require "fileutils"
require "tmpdir"

REPO_ROOT = File.expand_path("../..", __dir__)
LIB_PATH = File.join(REPO_ROOT, "lib")
$LOAD_PATH.unshift(LIB_PATH) unless $LOAD_PATH.include?(LIB_PATH)

require "active_record"
require "paper_trail"
require "paper_trail/frameworks/active_record"
require "paper_trail/serializers/json"

PaperTrail.config.serializer = PaperTrail::Serializers::JSON
PaperTrail.config.enabled = true

RESTRICTED = "secret_note"
AUTHORIZED_OLD = "initial-note"
BASELINE_RE = /^Initial/
WORKDIR = File.expand_path(
  ENV.fetch("PT_DISCLOSURE_WORKDIR", File.join(Dir.tmpdir, "pt-disclosure"))
)
FileUtils.mkdir_p(WORKDIR)

$checks = []

def check(label, actual, expected)
  passed = actual == expected
  $checks << {
    "label" => label,
    "passed" => passed,
    "actual" => actual.inspect,
    "expected" => expected.inspect
  }
  puts "  [#{passed ? "PASS" : "FAIL"}] #{label}"
  unless passed
    puts "         actual:   #{actual.inspect}"
    puts "         expected: #{expected.inspect}"
  end
  passed
end

def connect!(database = ":memory:")
  ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: database)
  ActiveRecord::Base.connection
end

def create_tables!(json:)
  column = json ? :json : :text
  ActiveRecord::Base.connection.create_table(:versions, force: true) do |t|
    t.string :item_type
    t.integer :item_id
    t.string :item_subtype
    t.string :event
    t.string :whodunnit
    t.public_send(column, :object)
    t.public_send(column, :object_changes)
    t.datetime :created_at, precision: 6
  end
  ActiveRecord::Base.connection.create_table(:records, force: true) do |t|
    t.string :name
    t.string :secret_note
    t.string :color
  end
end

def define_models
  Object.send(:remove_const, :DemoVersion) if defined?(DemoVersion)
  Object.send(:remove_const, :Record) if defined?(Record)

  version_class = Class.new(ActiveRecord::Base) do
    self.table_name = "versions"
    include PaperTrail::VersionConcern
  end
  Object.const_set(:DemoVersion, version_class)

  record_class = Class.new(ActiveRecord::Base) do
    self.table_name = "records"
    has_paper_trail versions: { class_name: "DemoVersion" }
  end
  Object.const_set(:Record, record_class)
end

def reset_policies!
  PaperTrail::Visibility.reset!
  PaperTrail::Visibility.define(
    :partner,
    restricted: [RESTRICTED]
  )
  PaperTrail::Visibility.define(
    :archivist,
    restricted: [RESTRICTED],
    authorized_values: { RESTRICTED => [AUTHORIZED_OLD] }
  )
  PaperTrail::Visibility.define(
    :name_only,
    visible: %w[name]
  )
end

def build_histories
  a = Record.create!(name: "apple", secret_note: AUTHORIZED_OLD, color: "red")
  a.update!(name: "apricot")

  b = Record.create!(name: "banana", secret_note: AUTHORIZED_OLD, color: "blue")
  b.update!(secret_note: "revised-note")

  c = Record.create!(name: "cherry", secret_note: "third-note")
  c.update!(name: "cherry-2", secret_note: "latest-note")
  [a, b, c]
end

def version_class
  Record.paper_trail.version_class
end

def serialized_change(name)
  changed = version_class.where_object_changes(name: name).first
  changed.changeset
end

def json_storage_checks
  puts "\nJSON column"
  reset_policies!
  a, b, c = build_histories

  check("internal sees restricted value",
    version_class.where_object_changes(secret_note: AUTHORIZED_OLD).count, 3)
  check("internal sees restricted existence",
    version_class.where_attribute_changes(:secret_note).count, 5)
  restricted = { secret_note: AUTHORIZED_OLD }
  check("partner cannot query restricted value",
    version_class.where_object_changes(restricted, visibility: :partner).count, 0)
  check("partner cannot query restricted from",
    version_class.where_object_changes_from(restricted, visibility: :partner).count, 0)
  check("partner cannot query restricted to",
    version_class.where_object_changes_to(restricted, visibility: :partner).count, 0)
  check("partner cannot query restricted existence",
    version_class.where_attribute_changes(:secret_note, visibility: :partner).count, 0)
  check("partner cannot query restricted object",
    version_class.where_object(restricted, visibility: :partner).count, 0)
  check("public predicate still works",
    version_class.where_object_changes(name: "apricot", visibility: :partner).count, 1)
  check("public from still works",
    version_class.where_object_changes_from(name: "apple", visibility: :partner).count, 1)
  check("visible list excludes other fields",
    version_class.where_attribute_changes(:secret_note, visibility: :name_only).count, 0)
  check("visible list allows named field",
    version_class.where_attribute_changes(:name, visibility: :name_only).count, 5)

  check("archivist from authorized value",
    version_class.where_object_changes_from(
      { secret_note: AUTHORIZED_OLD },
      visibility: :archivist
    ).count,
    1)
  check("archivist to unauthorized value",
    version_class.where_object_changes_to(
      { secret_note: "revised-note" },
      visibility: :archivist
    ).count,
    0)
  check("archivist existence still hidden",
    version_class.where_attribute_changes(:secret_note, visibility: :archivist).count, 0)

  pub = version_class.where_object_changes(name: "apricot", visibility: :partner).first
  check("partner changeset hides restricted", pub.changeset, { "name" => %w[apple apricot] })
  check("partner object hides restricted", pub.object.slice("name"), { "name" => "apple" })
  check("partner read_attribute hides restricted",
    pub.read_attribute(:object).slice("name"), { "name" => "apple" })
  check("partner inspect hides restricted", pub.inspect.include?(RESTRICTED), false)
  check("partner as_json hides restricted", pub.as_json.fetch("object").key?(RESTRICTED), false)
  check("partner pluck hides restricted",
    version_class.where_object_changes(name: "apricot", visibility: :partner).
      pluck(:object_changes),
    [{ "name" => %w[apple apricot] }])
  check("partner relation keeps policy through spawn",
    version_class.where_object_changes(name: "apricot", visibility: :partner).
      where("1=1").first.changeset.include?(RESTRICTED),
    false)

  internal = version_class.where_object_changes(name: "apricot").first
  check("internal changeset remains complete",
    serialized_change("apricot"), { "name" => %w[apple apricot] })
  check("internal object remains complete", internal.object.fetch(RESTRICTED), AUTHORIZED_OLD)
  check("raw column still retained in DB", internal[:object].fetch(RESTRICTED), AUTHORIZED_OLD)

  check("unknown policy raises", begin
    version_class.where_object(name: "apple", visibility: :unknown).to_a
    :no_error
  rescue PaperTrail::InvalidOption
    :error
  end, :error)
end

def text_storage_checks
  puts "\nSerialized (text) column"
  reset_policies!
  a, b, c = build_histories

  check("partner cannot query serialized restricted value",
    version_class.where_object(secret_note: AUTHORIZED_OLD, visibility: :partner).count, 0)
  check("partner cannot query serialized restricted existence",
    version_class.where_attribute_changes(:secret_note, visibility: :partner).count, 0)
  check("partner public lookup still works",
    version_class.where_object(name: "apple", visibility: :partner).count, 1)
  check("internal serialized lookup still works",
    version_class.where_object(secret_note: AUTHORIZED_OLD).count, 2)
  check("partner serialized output hides restricted",
    version_class.where_object(name: "apple", visibility: :partner).
      first.object.include?(RESTRICTED),
    false)
  check("internal serialized output remains complete",
    version_class.where_object(name: "apple").first.object.include?(RESTRICTED), true)
end

def run
  puts "PaperTrail visibility acceptance harness"
  puts "workdir: #{WORKDIR}"

  connect!
  create_tables!(json: true)
  define_models
  json_storage_checks

  connect!(":memory:")
  create_tables!(json: false)
  define_models
  text_storage_checks

  failures = $checks.reject { |entry| entry["passed"] }
  puts "\n#{ $checks.size } checks, #{failures.size} failed"
  exit(failures.empty? ? 0 : 1)
end

run if $PROGRAM_NAME == __FILE__
