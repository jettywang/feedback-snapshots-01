# Diagnosis CLI: explain where a routing key actually lands on each broker.
#
#   ruby incident/explain_routes.rb device.eu.reading [more.keys ...]
#
# For every broker it lists, for the devices.events exchange, which queues
# the key is routed to and via which binding, plus the bindings that do NOT
# match. This makes the actual subscription set of the same routing key
# under the old and new routing conventions explainable.

require_relative "topology"

module ExplainRoutes
  module_function

  # AMQP 0-9-1 topic matching: * matches exactly one word, # matches zero or more
  def topic_match?(pattern, key)
    p = pattern.split(".")
    k = key.split(".")
    match = lambda do |pi, ki|
      return ki == k.size if pi == p.size
      case p[pi]
      when "#"
        (ki..k.size).any? { |skip| match.call(pi + 1, skip) }
      when "*"
        ki < k.size && match.call(pi + 1, ki + 1)
      else
        ki < k.size && p[pi] == k[ki] && match.call(pi + 1, ki + 1)
      end
    end
    match.call(0, 0)
  end

  def explain(broker, key)
    cfg = Topology::BROKERS.fetch(broker)
    rows = Topology.bindings(broker)
    puts "#{broker} broker (#{cfg[:host]}) exchange #{Topology::EXCHANGE} (topic), key #{key.inspect}:"
    hits = rows.select { |b| topic_match?(b["routing_key"], key) }
    if hits.empty?
      puts "  routed to NO queue (message is dropped as unroutable)"
    else
      hits.each { |b| puts "  -> #{b['destination']}  (binding #{b['routing_key'].inspect})" }
    end
    (rows - hits).each { |b| puts "  x  #{b['destination']}  (binding #{b['routing_key'].inspect} does not match)" }
    puts
    hits.map { |b| b["destination"] }
  end
end

if __FILE__ == $PROGRAM_NAME
  keys = ARGV
  if keys.empty?
    warn "usage: ruby incident/explain_routes.rb <routing-key> [more-keys ...]"
    exit 1
  end
  keys.each do |key|
    %w[old new].each { |broker| ExplainRoutes.explain(broker, key) }
    translated = Topology.translate(key)
    if translated
      puts "translation old->new: #{key} => #{translated}"
      ExplainRoutes.explain("new", translated)
    end
    puts "-" * 72
  end
end
