# frozen_string_literal: true

require 'logger'
require 'stringio'

module Demo
  # StringIO that survives Rack/LogSubscriber flush cycles. Rails calls
  # +close+ (via Logger#close / flush_all!) on the request logger, which would
  # shut a plain StringIO and make every later write raise "not opened for
  # writing". The in-memory sink must stay open for the whole process.
  class PersistentBuffer < StringIO
    def close; end

    def close_write; end
  end

  # A Logger over an in-memory buffer so a test can assert on the exact lines
  # the native Rails pipeline and Lograge each wrote.
  class Sink
    attr_reader :io

    def initialize(name)
      @name = name
      @lock = Mutex.new
      @io = PersistentBuffer.new
      @logger = Logger.new(@io, level: Logger::DEBUG, progname: name)
    end

    attr_reader :logger, :io

    def lines
      @lock.synchronize { @io.string.lines.map(&:chomp) }
    end

    # Truncate the shared buffer in place. The Logger keeps the same IO object
    # (and the same reference subscribers hold), while previously captured lines
    # are discarded for the next assertion window. A mutable string is required:
    # under frozen_string_literal a bare +''+ would be frozen and Ruby's StringIO
    # rejects writes to a frozen backing string.
    def reset!
      @lock.synchronize { @io.string = +'' }
    end

    def to_s
      "#<#{self.class.name} #{@name} lines=#{lines.size}>"
    end
  end
end
