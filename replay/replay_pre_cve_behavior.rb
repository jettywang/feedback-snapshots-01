# frozen_string_literal: true

# Demonstrates the PRE-2.1.1 behavior (before CVE-2025-46336) by removing the
# existence guard in Pool#write_session. Same harness as replay_pool_race.rb.
# Run:  ruby -Ilib replay/replay_pre_cve_behavior.rb

require_relative 'replay_pool_race'

# Revert just the guard line, restoring the old "always store" implementation.
class Rack::Session::Pool
  def write_session(req, session_id, new_session, options)
    @mutex.synchronize do
      @pool.store session_id.private_id, new_session
      session_id
    end
  end
end

puts
puts '#' * 80
puts '# PRE-2.1.1 REPLAY: write_session has NO existence guard (CVE-2025-46336)'
puts '#' * 80

same_session_scenario('LEGACY A: RENEW first, then WRITE (no guard)', :renew, %i[renew write])
same_session_scenario('LEGACY B: DROP first, then WRITE (no guard)', :drop, %i[drop write])
