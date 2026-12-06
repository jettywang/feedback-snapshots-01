# frozen_string_literal: true

require "shrine/mirror/recovery"

class Shrine
  module Plugins
    # The `mirror_recovery` plugin adds recoverable, version-fenced mirror
    # state on top of the `mirroring` plugin.
    #
    # It registers the mirroring upload block so that every primary upload
    # enqueues a durable `Shrine::Mirror::Task` instead of mirroring inline.
    # A `Shrine::Mirror::Worker` (driven by your background job or cron) then
    # confirms each mirror target independently:
    #
    #     Shrine.plugin :mirroring, mirror: { store: [:backup_a, :backup_b] }, delete: false
    #     Shrine.plugin :mirror_recovery, state_file: "tmp/mirror-state.json"
    #
    #     # After the primary upload:
    #     Shrine.mirror_recovery.run_once
    #
    # State is kept in a `Shrine::Mirror::StateStore` (in memory by default),
    # a `Shrine::Mirror::JsonStateStore` (`state_file:`), or any custom store
    # implementing `#save_task`, `#fetch`, `#tasks`.
    module MirrorRecovery
      def self.configure(uploader, state_store: nil, state_file: nil,
                        install_background_block: true, **_options)
        store = resolve_store(state_store, state_file)
        coordinator = Shrine::Mirror::Coordinator.new(uploader, store)
        uploader.opts[:mirror_recovery] = { coordinator: coordinator, state_store: store }

        if install_background_block && uploader.opts[:mirroring] &&
           !uploader.opts[:mirroring][:upload_block]
          uploader.mirror_upload_block do |file, **|
            coordinator.enqueue(file)
          end
        end
      end

      def self.resolve_store(state_store, state_file)
        case state_store
        when Shrine::Mirror::StateStore
          state_store
        when Symbol, String
          if state_store.to_sym == :json
            Shrine::Mirror::JsonStateStore.new(state_file || "tmp/shrine-mirror-state.json")
          else
            raise ArgumentError, "unknown mirror recovery state store: #{state_store.inspect}"
          end
        when nil
          if state_file
            Shrine::Mirror::JsonStateStore.new(state_file)
          else
            Shrine::Mirror::StateStore.new
          end
        else
          raise ArgumentError,
                "state_store must be a Shrine::Mirror::StateStore, :json, or nil (got #{state_store.inspect})"
        end
      end

      module ClassMethods
        # Returns the configured `Shrine::Mirror::Coordinator`.
        def mirror_recovery
          config = opts[:mirror_recovery]
          fail Error, "mirror_recovery plugin is not configured on #{self}" unless config
          config[:coordinator]
        end
      end
    end

    register_plugin(:mirror_recovery, MirrorRecovery)
  end
end
