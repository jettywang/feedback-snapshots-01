$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "request_store"

queue = Queue.new

RequestStore.begin!
RequestStore.write(:tracking_id, "TRACK-123")
RequestStore.write(:cart_id, "CART-9")
RequestStore.write(:request_only, "not allowed to travel")

# The caller decides which fields may leave the request.
handoff = RequestStore.capture(:tracking_id)
queue << handoff

RequestStore.write(:tracking_id, "TRACK-CHANGED")

worker = Fiber.new do
  payload = queue.pop

  RequestStore.restore(payload) do
    puts "worker tracking_id:   #{RequestStore.read(:tracking_id).inspect}"
    puts "worker cart_id:       #{RequestStore.read(:cart_id).inspect}"
    puts "worker request_only:  #{RequestStore.read(:request_only).inspect}"

    # A change made here must not leak back into the original request.
    RequestStore.write(:tracking_id, "TRACK-WORKER")
    puts "worker wrote:         #{RequestStore.read(:tracking_id).inspect}"
  end

  # A failing task still exits the restore scope and leaves the worker store intact.
  begin
    RequestStore.restore(payload) { raise "task failed" }
  rescue RuntimeError => e
    puts "worker after error:   #{RequestStore.read(:tracking_id).inspect} (#{e.message})"
  end

  puts "worker after scope:   #{RequestStore.read(:tracking_id).inspect}"
end

worker.resume

puts "caller tracking_id:   #{RequestStore.read(:tracking_id).inspect}"
puts "caller cart_id:       #{RequestStore.read(:cart_id).inspect}"
puts "caller request_only:  #{RequestStore.read(:request_only).inspect}"
RequestStore.end!
