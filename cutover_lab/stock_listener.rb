# frozen_string_literal: true
# A minimal independent LISTEN/NOTIFY subscriber built directly on
# Sequel::Database#listen (the pre-existing mechanism).  Used by the
# coordinator's legacy/naive listeners and by the peer-3 observer so the
# cutover exercise compares the new CutoverSubscription against independent
# stock sessions.

require_relative 'common'

class StockListener
  attr_reader :db, :channel, :name, :log, :error, :backend_pid

  def initialize(db, channel, name, on_event: nil, on_tick: nil)
    @db = db
    @channel = channel
    @name = name
    @on_event = on_event
    @on_tick = on_tick
    @stop = false
    @log = []
    @log_mutex = Mutex.new
    @ready_mutex = Mutex.new
    @ready_cond = ConditionVariable.new
    @ready_pid = nil
    @error = nil
    @thread = Thread.new { run }
    @thread.name = "stock-listen-#{name}" if @thread.respond_to?(:name=)
  end

  def wait_ready(timeout = 20)
    deadline = CutoverLab.mono + timeout
    @ready_mutex.synchronize do
      while @ready_pid.nil?
        remaining = deadline - CutoverLab.mono
        return false if remaining <= 0
        @ready_cond.wait(@ready_mutex, remaining)
      end
      true
    end
  end

  def stop!(timeout = 10)
    @stop = true
    @thread.join(timeout) if @thread && @thread != Thread.current
    if @thread.alive?
      raise "stock listener #{@name} thread did not stop (#{@error&.class}: #{@error&.message})"
    end
    @db.disconnect
    true
  end

  def notified_keys
    @log_mutex.synchronize { @log.map { |r| r[:key] } }
  end

  def records
    @log_mutex.synchronize { @log.dup }
  end

  private

  def run
    while !@stop
      begin
        @db.listen(
          @channel,
          :timeout => 0.1,
          :after_listen => lambda { |conn|
            @backend_pid = conn.backend_pid rescue nil
            @ready_mutex.synchronize do
              @ready_pid = @backend_pid || true
              @ready_cond.broadcast
            end
          },
          :loop => lambda { |_conn|
            @on_tick&.call(self)
            throw :stop if @stop
          }
        ) do |_channel, pid, payload|
          record = build_record(pid, payload)
          @log_mutex.synchronize { @log << record }
          @on_event&.call(record)
        end
      rescue => e
        break if @stop
        @error = e
        CutoverLab.log "stock listener #{@name} error: #{e.class}: #{e.message}"
        sleep(0.2)
      end
    end
  end

  def build_record(pid, payload)
    rec = { :recv_mono => CutoverLab.mono, :pid => pid, :raw => payload }
    begin
      data = Sequel::Postgres::CutoverProtocol.decode(payload)
      rec[:source] = data['s']
      rec[:seq] = data['q']
      rec[:key] = data['k']
      rec[:t0] = data['t0']
      rec[:latency_ms] = data['t0'] ? ((rec[:recv_mono] - data['t0'].to_f) * 1000.0).round(3) : nil
    rescue ArgumentError
      rec[:key] = nil
    end
    rec
  end
end
