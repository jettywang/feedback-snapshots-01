# Shared topology and routing-convention definitions for the devices.events
# broker-migration incident.
#
# Two independent RabbitMQ brokers carry a same-named topic exchange,
# devices.events, with different routing-key conventions:
#
#   old broker: device.<region>.<event>   e.g. device.eu.reading
#   new broker: <region>.device.<event>   e.g. eu.device.reading
#
# The broken cutover state bridges old -> new with a key-preserving relay and
# a "temporary" catch-all binding device.# -> region.us.inbox on the new
# broker, which leaks every legacy message (both regions) to us subscribers.

require "bunny"
require "json"
require "net/http"
require "uri"

module Topology
  EXCHANGE = "devices.events"
  REGIONS = %w[eu us].freeze
  EVENTS = %w[reading alert].freeze

  STAGING_QUEUE = "bridge.staging"        # old broker: captures everything old clients publish
  PARKED_QUEUE  = "migration.parked"      # old broker: untranslatable keys are parked here
  INBOX = ->(region) { "region.#{region}.inbox" }

  COMPAT_PATTERN = "device.#"             # the catch-all that caused the leak
  OLD_PATTERN  = ->(region) { "device.#{region}.#" }
  NEW_PATTERN  = ->(region) { "#{region}.device.#" }

  BROKERS = {
    "old" => { host: ENV["LAB_OLD_HOST"], port: 5672 },
    "new" => { host: ENV["LAB_NEW_HOST"], port: 5672 },
  }.freeze

  module_function

  def old_key(region, event) = "device.#{region}.#{event}"
  def new_key(region, event) = "#{region}.device.#{event}"

  # old convention -> new convention; nil when the key is not a valid
  # old-convention key (caller must park the message, never guess a route)
  def translate(key)
    parts = key.split(".")
    return nil unless parts.size == 3 && parts[0] == "device"
    return nil unless REGIONS.include?(parts[1]) && EVENTS.include?(parts[2])

    new_key(parts[1], parts[2])
  end

  def connection(broker)
    cfg = BROKERS.fetch(broker)
    Bunny.new(host: cfg[:host], port: cfg[:port],
              user: ENV.fetch("LAB_USER"), password: ENV.fetch("LAB_PASSWORD"),
              automatically_recover: false).tap(&:start)
  end

  def declare_exchange(channel)
    channel.topic(EXCHANGE, durable: true)
  end

  # Broken cutover state: staging + catch-all compat binding on the new broker
  def setup_broken!
    old = connection("old")
    ch = old.create_channel
    x = declare_exchange(ch)
    ch.queue(STAGING_QUEUE, durable: true).bind(x, routing_key: "#")
    ch.queue(PARKED_QUEUE, durable: true)
    old.close

    new_conn = connection("new")
    ch = new_conn.create_channel
    x = declare_exchange(ch)
    REGIONS.each do |region|
      ch.queue(INBOX.call(region), durable: true).bind(x, routing_key: NEW_PATTERN.call(region))
    end
    ch.queue(INBOX.call("us"), durable: true).bind(x, routing_key: COMPAT_PATTERN)
    new_conn.close
  end

  # The fix, step 2: the relay now translates keys, so the catch-all compat
  # binding is dead weight and is removed
  def remove_compat_binding!
    conn = connection("new")
    ch = conn.create_channel
    x = declare_exchange(ch)
    ch.queue(INBOX.call("us"), durable: true).unbind(x, routing_key: COMPAT_PATTERN)
    conn.close
  end

  def reset!
    BROKERS.each_key do |broker|
      conn = connection(broker)
      deletions = [[:exchange, EXCHANGE]] +
                  ([STAGING_QUEUE, PARKED_QUEUE] + REGIONS.map { |r| INBOX.call(r) }).map { |q| [:queue, q] }
      deletions.each do |kind, name|
        ch = conn.create_channel
        begin
          kind == :exchange ? ch.exchange_delete(name) : ch.queue_delete(name)
        rescue StandardError
          nil
        ensure
          begin
            ch.close
          rescue StandardError
            nil
          end
        end
      end
      conn.close
    end
  end

  def queue_depth(broker, queue)
    data = api_get(broker, "/api/queues/%2F/#{URI.encode_www_form_component(queue)}")
    data ? data["messages"] : nil
  end

  def bindings(broker)
    api_get(broker, "/api/bindings").select { |b| b["source"] == EXCHANGE }
  end

  def api_get(broker, path)
    cfg = BROKERS.fetch(broker)
    uri = URI("http://#{cfg[:host]}:15672#{path}")
    req = Net::HTTP::Get.new(uri)
    req.basic_auth(ENV.fetch("LAB_USER"), ENV.fetch("LAB_PASSWORD"))
    res = Net::HTTP.start(uri.host, uri.port) { |http| http.request(req) }
    res.is_a?(Net::HTTPSuccess) ? JSON.parse(res.body) : nil
  end
end
