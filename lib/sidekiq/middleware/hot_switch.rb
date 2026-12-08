# frozen_string_literal: true

require "sidekiq/middleware/chain"

module Sidekiq
  module Middleware
    # HotSwitch makes a server middleware chain switchable at runtime without
    # stopping the process or interrupting jobs already in flight.
    #
    # Two versions of the chain are kept side by side, typically an approved
    # ("old") version and a candidate ("new") version:
    #
    #   switch = Sidekiq::Middleware::HotSwitch.new(config)
    #   switch.build(:old) { |chain| chain.add OldStatsMiddleware }  # approved default
    #   switch.build(:new) { |chain| chain.add NewStatsMiddleware }  # candidate upgrade
    #   capsule.use_hot_switch(switch)
    #
    # Every job snapshots the currently approved chain when it *enters* the
    # middleware. Switching versions therefore has these guarantees:
    #
    # * Jobs which entered before the switch keep running their original chain,
    #   so every entry/exit/resource cleanup pair stays balanced even when the
    #   business method raises.
    # * Work fetched after the switch point runs the newly approved chain.
    # * A switch only swaps a reference under a mutex; it starts no threads and
    #   never blocks a running job.
    #
    # The switch is per capsule. Other capsules keep processing their queues
    # untouched.
    class HotSwitch
      # Raised when a chain is activated before any version has been approved.
      class UnapprovedError < ThreadError; end

      attr_reader :active_version

      def initialize(config = nil)
        @config = config
        @mutex = Mutex.new
        @generations = {}
        @active_version = nil
        @inflight = Hash.new(0)
      end

      # Build (or replace) one named version of the chain.
      # The block receives a fresh Sidekiq::Middleware::Chain.
      #
      #   switch.build(:old) { |chain| chain.add OldMiddleware }
      def build(version, &block)
        version = version.to_sym
        chain = Sidekiq::Middleware::Chain.new(@config)
        block.call(chain) if block
        @mutex.synchronize do
          if @inflight[version] > 0
            raise UnapprovedError,
              "cannot rebuild #{version.inspect} while #{@inflight[version]} job(s) are in flight; use a new version name"
          end
          first_version = @generations.empty?
          @generations[version] = chain
          if first_version
            @active_version = version
          end
        end
        self
      end

      # Build a version if it does not exist yet and make it the active chain.
      # Newly fetched work runs this version from the return point onward.
      def activate(version, &block)
        version = version.to_sym
        @mutex.synchronize do
          if block
            if @inflight[version] > 0
              raise UnapprovedError,
                "cannot rebuild #{version.inspect} while #{@inflight[version]} job(s) are in flight; use a new version name"
            end
            chain = Sidekiq::Middleware::Chain.new(@config)
            block.call(chain)
            @generations[version] = chain
          elsif !@generations.key?(version)
            raise UnapprovedError, "version #{version.inspect} has not been built"
          end
          @active_version = version
        end
        self
      end

      # Roll back to a previously built version. Jobs already running the
      # current version finish on it; work fetched after the rollback uses
      # +version+.
      alias_method :rollback_to, :activate

      def version?(version)
        @mutex.synchronize { @generations.key?(version.to_sym) }
      end

      def active_chain
        @mutex.synchronize do
          chain = @generations[@active_version]
          raise UnapprovedError, "no middleware version has been approved" unless chain
          chain
        end
      end

      # Versions which still have at least one job inside their chain.
      def inflight_versions
        @mutex.synchronize { @inflight.select { |_, count| count > 0 }.keys }
      end

      def inflight_count(version = nil)
        @mutex.synchronize do
          if version
            @inflight[version.to_sym]
          else
            @inflight.values.sum
          end
        end
      end

      # @api private
      # Used by Sidekiq::Processor in place of Chain#invoke. The chain chosen
      # here is fixed for the whole job, so a switch mid-job cannot split the
      # entry/exit pair of a middleware instance.
      def invoke(*args, &block)
        version, chain = @mutex.synchronize do
          ver = @active_version
          selected = @generations[ver]
          raise UnapprovedError, "no middleware version has been approved" unless selected
          @inflight[ver] += 1
          [ver, selected]
        end
        # The local reference keeps the chain alive for the whole job even if
        # another thread rebuilds that version while we are inside it.
        chain.invoke(*args, &block)
      ensure
        @mutex.synchronize do
          count = @inflight[version] - 1
          if count <= 0
            @inflight.delete(version)
          else
            @inflight[version] = count
          end
        end
      end
    end
  end
end
