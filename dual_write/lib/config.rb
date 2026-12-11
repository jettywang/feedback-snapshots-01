# frozen_string_literal: true

require "pg"

# Dual-write coordination layer for a GoodJob queue migration.
#
# Two independent Postgres "shards" stand in for the legacy and the new
# GoodJob database. Each runs its own worker process and keeps committing new
# batches. Nothing about the two databases is synchronous or transactional;
# the coordination layer in this directory is what turns two streams of
# per-member terminal events into one exactly-once per-batch callback.
module DualWrite
  module Config
    OLD_HOST = ENV.fetch("LAB_OLD_HOST", "10.4.2.2")
    NEW_HOST = ENV.fetch("LAB_NEW_HOST", "10.4.2.3")
    PORT = ENV.fetch("LAB_OLD_PORT", "5432").to_i
    USER = ENV.fetch("LAB_USER", "lab")
    PASSWORD = ENV.fetch("LAB_PASSWORD", "lab")
    DB = ENV.fetch("LAB_DB", "lab")

    SHARDS = {
      old: OLD_HOST,
      new: NEW_HOST,
    }.freeze

    # The new shard additionally hosts the *coordinator* state (decision log +
    # outbox). It is ordinary durable Postgres storage, not an in-memory
    # singleton, so a coordinator process can crash and another can resume.
    COORDINATOR_SHARD = :new

    def self.shards
      SHARDS
    end

    def self.coordinator_shard
      COORDINATOR_SHARD
    end

    def self.connection_spec(host)
      { host: host, port: PORT, user: USER, password: PASSWORD, dbname: DB }
    end
  end
end
