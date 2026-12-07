# frozen_string_literal: true

class Shrine
  module Plugins
    # Routes reads of historical `UploadedFile` records through an explicit,
    # approved `Shrine::Cutover::MappingLedger`.
    #
    # This is the governance counterpart to `fallback_storage`: instead of
    # probing storages in order and serving the first key that `exists?`, the
    # read is redirected only when the record's serialized coordinates
    # (`storage` + `id`) match an `approved` mapping row that names the exact
    # legacy storage holding the approved bytes. Pending inventory candidates
    # and same-key objects in the new storage never redirect a read.
    #
    #   ledger = Shrine::Cutover::MappingLedger.load("mapping-ledger.json")
    #   Shrine.plugin :approved_mapping, ledger: ledger
    #
    # New writes keep using the normal `:store` uploader path; files written
    # after the cutover carry their own `storage` key and resolve normally.
    module ApprovedMapping
      def self.configure(uploader, ledger:, **)
        uploader.opts[:approved_mapping] ||= {}
        uploader.opts[:approved_mapping][:ledger] = ledger
      end

      module FileMethods
        def exists?
          mapping = approved_mapping
          mapping ? mapped_storage.exists?(id) : super
        end

        def url(**options)
          mapping = approved_mapping
          mapping ? mapped_storage.url(id, **options) : super
        end

        private

        def _open(**options)
          mapping = approved_mapping
          mapping ? mapped_storage.open(id, **options) : super
        end

        def approved_mapping_ledger
          shrine_class.opts.dig(:approved_mapping, :ledger)
        end

        def approved_mapping
          ledger = approved_mapping_ledger
          return nil unless ledger.respond_to?(:approved_for_coordinates)

          ledger.approved_for_coordinates(storage_key: storage_key, key: id)
        end

        def mapped_storage
          mapping = approved_mapping
          shrine_class.find_storage(mapping.target_storage)
        end
      end
    end

    register_plugin(:approved_mapping, ApprovedMapping)
  end
end
