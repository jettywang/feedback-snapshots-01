# frozen-string-literal: true

require_relative '../../spec_helper'

describe 'Rack::Test::Session clock' do
  start_time = Time.utc(2026, 1, 1, 12, 0, 0)

  def clocked_session(time)
    session = Rack::Test::Session.new(Rack::Test::FAKE_APP)
    session.clock = time
    session
  end

  it 'expires, replaces, and scopes cookies using the session clock' do
    session = clocked_session(start_time)

    session.get '/cookies/clocked/set', 'value' => 'relative', 'max-age' => '60'
    response_before = session.last_response
    session.get '/clocked-alt/set', 'value' => 'other'

    session.get '/cookies/clocked/show'
    session.last_request.cookies.must_equal 'clocked' => 'relative'
    session.get '/clocked-alt/show'
    session.last_request.cookies.must_equal 'clocked' => 'other'

    session.get '/clocked-alt/expire'
    session.get '/clocked-alt/show'
    session.last_request.cookies.must_equal({})
    session.get '/cookies/clocked/show'
    session.last_request.cookies.must_equal 'clocked' => 'relative'

    session.clock = start_time + 61
    session.get '/cookies/clocked/show'
    session.last_request.cookies.must_equal({})

    response_before.headers['set-cookie'].must_equal 'clocked=relative; path=/cookies/clocked; max-age=60'
    response_before.body.must_equal 'Set'
  end

  it 'keeps sessions with different fixed clocks independent' do
    session = clocked_session(start_time)
    session.get '/cookies/clocked/set', 'value' => 'relative', 'max-age' => '60'

    other = clocked_session(start_time + 30)
    other.get '/cookies/clocked/set', 'value' => 'relative', 'max-age' => '60'

    session.clock = start_time + 61
    session.get '/cookies/clocked/show'
    session.last_request.cookies.must_equal({})

    other.get '/cookies/clocked/show'
    other.last_request.cookies.must_equal 'clocked' => 'relative'

    other.clock = start_time + 91
    other.get '/cookies/clocked/show'
    other.last_request.cookies.must_equal({})
  end

  it 'reads absolute expiration from the session clock' do
    session = clocked_session(Time.utc(1960, 1, 1))
    session.get '/clocked-alt/expire'
    session.get '/clocked-alt/show'
    session.last_request.cookies.must_equal 'clocked' => 'expired'

    session.clock = Time.utc(1970, 1, 2)
    session.get '/clocked-alt/show'
    session.last_request.cookies.must_equal({})
  end
end
