require "helper"
require "stringio"

class IdentityTest < Minitest::Test
  def setup
    @saved_wid = Faktory::Client.wid
    @saved_env = ENV["FAKTORY_WID"]
    ENV.delete("FAKTORY_WID")
    @saved_option = Faktory.options[:wid]
    Faktory.options.delete(:wid)
  end

  def teardown
    ENV["FAKTORY_WID"] = @saved_env
    if @saved_option.nil?
      Faktory.options.delete(:wid)
    else
      Faktory.options[:wid] = @saved_option
    end
    if @saved_wid.to_s.empty?
      Faktory::Client.worker!
    else
      Faktory::Client.worker!(@saved_wid)
    end
  end

  def test_worker_bang_generates_unique_random_wid
    Faktory::Client.worker!
    first = Faktory::Client.wid
    assert_match(/\A[0-9a-f]{16}\z/, first)

    Faktory::Client.worker!
    refute_equal first, Faktory::Client.wid
  end

  def test_explicit_wid_argument_wins
    Faktory::Client.worker!("fleet-worker-42")
    assert_equal "fleet-worker-42", Faktory::Client.wid
  end

  def test_faktory_wid_env_is_honored
    ENV["FAKTORY_WID"] = "env-worker-7"
    Faktory::Client.worker!
    assert_equal "env-worker-7", Faktory::Client.wid
  end

  def test_options_wid_is_used_without_env
    Faktory.options[:wid] = "config-worker-9"
    Faktory::Client.worker!
    assert_equal "config-worker-9", Faktory::Client.wid
  end

  def test_env_wid_takes_precedence_over_options
    Faktory.options[:wid] = "config-worker-9"
    ENV["FAKTORY_WID"] = "env-worker-7"
    Faktory::Client.worker!
    assert_equal "env-worker-7", Faktory::Client.wid
  end

  def test_empty_explicit_value_falls_back_to_random
    Faktory::Client.worker!("")
    assert_match(/\A[0-9a-f]{16}\z/, Faktory::Client.wid)
  end

  class FakeSocket
    def initialize
      @buf = +""
      @closed = false
    end

    def puts(line)
      @buf << line << "\n"
    end

    def string
      @buf
    end

    def close
      @closed = true
    end

    def closed?
      @closed
    end
  end

  def test_client_close_sends_end_once_and_unregisters
    client = Faktory::Client.allocate
    sock = FakeSocket.new
    client.instance_variable_set(:@sock, sock)
    client.instance_variable_set(:@location, URI("tcp://localhost:7419"))
    Faktory::Connection.register(client)

    client.close
    assert_includes sock.string, "END\n"
    assert sock.closed?
    assert_nil client.instance_variable_get(:@sock)
    refute_includes Faktory::Connection.clients, client

    # A second close is a no-op and must not raise.
    client.close
  end
end
