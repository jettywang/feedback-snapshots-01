# frozen_string_literal: false
require_relative 'drb'
require 'monitor'

module DRb

  # Timer id conversion keeps objects alive for a certain amount of time after
  # their last access.  The default time period is 600 seconds and can be
  # changed upon initialization.
  #
  # To use TimerIdConv:
  #
  #  DRb.install_id_conv TimerIdConv.new 60 # one minute

  class TimerIdConv < DRbIdConv
    class TimerHolder2 # :nodoc:
      include MonitorMixin

      class InvalidIndexError < RuntimeError; end

      def initialize(keeping=600)
        super()
        # Maps an object id to the object together with the absolute time
        # (Time) at which the entry is allowed to expire.  Every object gets
        # its own deadline, which is renewed on each access, so an actively
        # referenced object is never reclaimed merely because unrelated
        # traffic advanced a shared rotation window.
        @table = {}
        @keeping = keeping
        # Retained for backward compatibility (some code pokes at this
        # instance variable).  Reclamation is now driven lazily by per-object
        # deadlines instead of a dedicated timer, so it stays nil.
        @expires = nil
        @next_prune = nil
      end

      def add(obj)
        synchronize do
          key = obj.__id__
          @table[key] = [obj, Time.now + @keeping]
          return key
        end
      end

      def fetch(key)
        synchronize do
          prune
          entry = @table[key]
          raise InvalidIndexError if entry.nil?
          obj, = entry
          # Renew the deadline: a live reference stays reachable as long as
          # it keeps being used, regardless of how long the service has run.
          @table[key] = [obj, Time.now + @keeping]
          return obj
        end
      end

      private
      # Drop only the entries whose own deadline has passed.  The sweep is
      # amortized so the common path stays O(1); no background thread or
      # ObjectSpace finalizer is involved, hence nothing accumulates as the
      # service is toggled online/offline.
      def prune
        now = Time.now
        return if @next_prune && now < @next_prune
        @table.delete_if { |_, (_, deadline)| deadline <= now }
        @next_prune = now + @keeping
      end
    end

    # Creates a new TimerIdConv which will hold objects for +keeping+ seconds.
    def initialize(keeping=600)
      @holder = TimerHolder2.new(keeping)
    end

    def to_obj(ref) # :nodoc:
      return super if ref.nil?
      @holder.fetch(ref)
    rescue TimerHolder2::InvalidIndexError
      raise "invalid reference"
    end

    def to_id(obj) # :nodoc:
      return @holder.add(obj)
    end
  end
end

# DRb.install_id_conv(TimerIdConv.new)
