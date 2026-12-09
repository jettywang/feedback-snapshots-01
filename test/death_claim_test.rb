# frozen_string_literal: true

require_relative "helper"
require "sidekiq/job_retry"

class DeathClaimJob
  include Sidekiq::Job

  sidekiq_class_attribute :exhausted_count

  sidekiq_retries_exhausted do |job, e|
    self.exhausted_count = (self.exhausted_count || 0) + 1
  end
end

describe "death claims" do
  def redis_url(db)
    uri = URI.parse(ENV["REDIS_URL"])
    uri.path = "/#{db}"
    uri.to_s
  end

  def flushdb(db)
    c = RedisClient.new(url: redis_url(db))
    c.call("FLUSHDB")
    c.close
  end

  def zcard(db, key)
    c = RedisClient.new(url: redis_url(db))
    c.call("ZCARD", key)
  ensure
    c&.close
  end

  def zrange(db, key)
    c = RedisClient.new(url: redis_url(db))
    c.call("ZRANGE", key, 0, -1)
  ensure
    c&.close
  end

  # Simulates one side of a Redis cutover: its own Redis for queues
  # and retries, plus the shared death store for claims and the morgue.
  def cutover_config(db, death_db)
    cfg = Sidekiq::Config.new
    cfg.logger = NULL_LOGGER
    cfg.redis = {url: redis_url(db)}
    cfg.death_store = {url: redis_url(death_db)}
    @cutover_configs << cfg
    cfg
  end

  def shutdown_config(cfg)
    [:@redis, :@death_store].each do |ivar|
      pool = cfg.instance_variable_get(ivar)
      pool&.shutdown(&:close)
    end
  end

  def jobstr(options = {})
    Sidekiq.dump_json({"class" => "DeathClaimJob", "args" => [1, 2, "foo"]}.merge(options))
  end

  before do
    @config = reset!
    # Config::DEFAULTS[:death_handlers] is shared between Config
    # instances, make sure no other test's handlers leak into ours
    @config.death_handlers.clear
    @cutover_configs = []
    [10, 11, 12].each { |db| flushdb(db) }
    DeathClaimJob.exhausted_count = 0
  end

  after do
    @config.death_handlers.clear
    @cutover_configs.each { |cfg| shutdown_config(cfg) }
    [10, 11, 12].each { |db| flushdb(db) }
    DeathClaimJob.exhausted_count = nil
  end

  it "runs death handling exactly once for a duplicated terminal failure" do
    deaths = 0
    @config.death_handlers << proc { |job, ex| deaths += 1 }
    handler = Sidekiq::JobRetry.new(@config)
    job = jobstr("jid" => "dup-jid", "retry" => 1, "retry_count" => 0)

    2.times do
      assert_raises(Sidekiq::JobRetry::Handled) do
        handler.local(DeathClaimJob.new, job, "default") { raise "kerblammo!" }
      end
    end

    assert_equal 1, DeathClaimJob.exhausted_count
    assert_equal 1, deaths
    assert_equal 1, Sidekiq::DeadSet.new.size
  end

  it "records a claim which expires with the dead job timeout" do
    handler = Sidekiq::JobRetry.new(@config)
    assert_raises(Sidekiq::JobRetry::Handled) do
      handler.local(DeathClaimJob.new, jobstr("jid" => "claimed-jid", "retry" => 0), "default") { raise "kerblammo!" }
    end

    Sidekiq.redis do |conn|
      assert conn.get("death:claimed-jid")
      ttl = conn.call("PTTL", "death:claimed-jid")
      assert_operator ttl, :>, 0
      assert_operator ttl, :<=, @config[:dead_timeout_in_seconds] * 1000
    end
  end

  it "runs death handlers once for a duplicated non-retry job" do
    deaths = 0
    @config.death_handlers << proc { |job, ex| deaths += 1 }
    handler = Sidekiq::JobRetry.new(@config)
    job = jobstr("jid" => "noretry-jid", "retry" => false)

    2.times do
      assert_raises(Sidekiq::JobRetry::Handled) do
        handler.global(job, "default") { raise "kerblammo!" }
      end
    end

    assert_equal 1, deaths
  end

  it "coordinates exactly-once death handling across a Redis cutover" do
    old_cfg = cutover_config(10, 12)
    new_cfg = cutover_config(11, 12)
    old_handler = Sidekiq::JobRetry.new(old_cfg)
    new_handler = Sidekiq::JobRetry.new(new_cfg)
    deaths = 0
    # death_handlers is a shared array, both configs see the same handler
    old_cfg.death_handlers << proc { |job, ex| deaths += 1 }

    # the old side processes the final failure while the migrated copy
    # of the same payload fails terminally on the new side
    job = jobstr("jid" => "cutover-jid", "retry" => 1, "retry_count" => 0)
    assert_raises(Sidekiq::JobRetry::Handled) do
      old_handler.local(DeathClaimJob.new, job, "default") { raise "old side final failure" }
    end
    assert_raises(Sidekiq::JobRetry::Handled) do
      new_handler.local(DeathClaimJob.new, job, "default") { raise "new side late failure" }
    end

    assert_equal 1, DeathClaimJob.exhausted_count
    assert_equal 1, deaths

    # the terminal state is recorded exactly once, in the shared death
    # store, attributed to the attempt which produced it
    dead = zrange(12, "dead")
    assert_equal 1, dead.size
    payload = Sidekiq.load_json(dead.first)
    assert_equal "cutover-jid", payload["jid"]
    assert_equal 1, payload["retry_count"]
    assert_equal "old side final failure", payload["error_message"]

    # nothing leaks into the per-side dead sets or retry sets
    assert_equal 0, zcard(10, "dead")
    assert_equal 0, zcard(11, "dead")
    assert_equal 0, zcard(10, "retry")
    assert_equal 0, zcard(11, "retry")
  end

  it "still compensates exactly once when the new side fails first" do
    old_handler = Sidekiq::JobRetry.new(cutover_config(10, 12))
    new_handler = Sidekiq::JobRetry.new(cutover_config(11, 12))
    job = jobstr("jid" => "cutover-jid-2", "retry" => 1, "retry_count" => 0)

    assert_raises(Sidekiq::JobRetry::Handled) do
      new_handler.local(DeathClaimJob.new, job, "default") { raise "new side failure" }
    end
    assert_raises(Sidekiq::JobRetry::Handled) do
      old_handler.local(DeathClaimJob.new, job, "default") { raise "old side late failure" }
    end

    assert_equal 1, DeathClaimJob.exhausted_count
    dead = zrange(12, "dead")
    assert_equal 1, dead.size
    payload = Sidekiq.load_json(dead.first)
    assert_equal 1, payload["retry_count"]
    assert_equal "new side failure", payload["error_message"]
  end

  it "allows a manually retried job to die again" do
    handler = Sidekiq::JobRetry.new(@config)
    job = jobstr("jid" => "reborn-jid", "retry" => 0)

    assert_raises(Sidekiq::JobRetry::Handled) do
      handler.local(DeathClaimJob.new, job, "default") { raise "first death" }
    end
    assert_equal 1, DeathClaimJob.exhausted_count

    # DeadSet#retry and JobSet#retry_all clear the claim this way
    @config.clear_death_claim("reborn-jid")
    Sidekiq.redis do |conn|
      assert_nil conn.get("death:reborn-jid")
    end

    assert_raises(Sidekiq::JobRetry::Handled) do
      handler.local(DeathClaimJob.new, job, "default") { raise "second death" }
    end
    assert_equal 2, DeathClaimJob.exhausted_count
  end

  it "keeps scheduling retries on the capsule redis, not the death store" do
    handler = Sidekiq::JobRetry.new(cutover_config(10, 12))
    job = jobstr("jid" => "retry-jid", "retry" => 2)

    assert_raises(Sidekiq::JobRetry::Handled) do
      handler.local(DeathClaimJob.new, job, "default") { raise "kerblammo!" }
    end

    assert_equal 1, zcard(10, "retry")
    assert_equal 0, zcard(12, "retry")
    assert_equal 0, zcard(12, "dead")
    assert_equal 0, DeathClaimJob.exhausted_count
  end
end
