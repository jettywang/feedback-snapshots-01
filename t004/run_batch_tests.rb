# frozen_string_literal: true
# Run the repository's real minitest batch files inside the curated Linux
# fixture (Rails 8.1 + minitest + sqlite3; mocha/debug replaced by shims).
$LOAD_PATH.unshift("/work/t004/test-shims")
$LOAD_PATH.unshift("/work/test")
require "/work/t004/test-shims/mocha"

ENV["TARGET_DB"] ||= "sqlite"
ENV["RAILS_ENV"] ||= "test"
ENV["BUNDLE_GEMFILE"] = "/nonexistent"

module Bundler
  def self.require(*_groups); end
  def self.setup(*_args); end
end

%w[configuration_test_helper jobs_test_helper processes_test_helper].each do |name|
  require_relative "/work/test/test_helpers/#{name}"
end

%w[test test_queue test_shard_one test_shard_two].each do |db|
  path = "/work/test/dummy/db/#{db}.sqlite3"
  File.delete(path) if File.exist?(path)
end

require "/work/test/dummy/config/environment"

# We prepare the sqlite databases ourselves; skip Rails' bin/rails schema
# maintenance subprocess (the curated fixture has no bundle for the lockfile).
ActiveRecord.maintain_test_schema = false

# Prepare the primary test database from its migrations so Rails'
# maintain_test_schema check (loaded by rails/test_help below) sees no pending.
main_migrations = [ "/work/test/dummy/db/migrate" ]
ActiveRecord::Migrator.migrations_paths = main_migrations
ActiveRecord::MigrationContext.new(main_migrations).migrate

# Prepare the Solid Queue queue database from the canonical queue schema.
test_config = Rails.application.config.database_configuration["test"]
queue_config = test_config["queue"]
primary_config = test_config["primary"]
ActiveRecord::Base.establish_connection(queue_config)
load "/work/test/dummy/db/queue_schema.rb"
ActiveRecord::Base.establish_connection(primary_config)
puts "T004_TEST_DB_PREPARED primary=#{primary_config["database"]} queue=#{queue_config["database"]}"

require "/work/test/test_helper"

files = (ENV["T004_TEST_FILES"] || "test/models/solid_queue/batch_test.rb").split(",")
files.each { |file| require File.join("/work", file) }

require "minitest/autorun"
