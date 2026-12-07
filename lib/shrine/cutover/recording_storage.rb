# frozen_string_literal: true

require "digest"

class Shrine
  module Cutover
    # Decorates a Shrine storage with a `RecordLog`, emitting one structured
    # record per `upload`/`open`/`url`/`exists?`/`delete` call. The decorator
    # is transparent to Shrine: it forwards the full storage contract and
    # exposes `#path`/`#audit_for` when the underlying storage provides them.
    class RecordingStorage
      attr_reader :target, :name, :log

      def initialize(target, name, log:)
        @target = target
        @name = name.to_s
        @log = log
      end

      def storage_impl
        @target.respond_to?(:implementation) ? @target.implementation : @target.class.name
      end

      def upload(io, id, **options)
        @target.upload(io, id, **options)
        @log.record(
          "storage.upload",
          storage: @name,
          storage_impl: storage_impl,
          key: id,
          landing_path: path_for(id),
          sha256: digest_for(id),
          size: size_for(id),
          options: options.empty? ? nil : options,
        )
      end

      def open(id, **options)
        io = @target.open(id, **options)
        landing = io.respond_to?(:path) && io.path ? File.expand_path(io.path) : path_for(id)
        @log.record(
          "storage.open",
          storage: @name,
          storage_impl: storage_impl,
          key: id,
          landing_path: landing,
          options: options.empty? ? nil : options,
        )
        io
      rescue Shrine::FileNotFound
        @log.record("storage.open_miss", storage: @name, storage_impl: storage_impl, key: id)
        raise
      end

      def url(id, **options)
        generated = @target.url(id, **options)
        @log.record(
          "storage.url",
          storage: @name,
          storage_impl: storage_impl,
          key: id,
          url: generated,
          options: options.empty? ? nil : options,
        )
        generated
      end

      def exists?(id)
        result = @target.exists?(id)
        @log.record(
          "storage.exists?",
          storage: @name,
          storage_impl: storage_impl,
          key: id,
          exists: result,
        )
        result
      end

      def delete(id, **options)
        @target.delete(id, **options)
        @log.record("storage.delete", storage: @name, storage_impl: storage_impl, key: id)
      end

      def path(id)
        @target.path(id)
      rescue NoMethodError
        super
      end

      def method_missing(method, *args, **kwargs, &block)
        if @target.respond_to?(method)
          @target.public_send(method, *args, **kwargs, &block)
        else
          super
        end
      end

      def respond_to_missing?(method, include_private = false)
        @target.respond_to?(method, include_private) || super
      end

      private

      def path_for(id)
        @target.path(id).to_s if @target.respond_to?(:path)
      rescue Shrine::Error
        nil
      end

      def digest_for(id)
        audit = @target.audit_for(id) if @target.respond_to?(:audit_for)
        return audit["sha256"] if audit&.dig("sha256")

        target_path = @target.path(id) if @target.respond_to?(:path)
        if target_path && File.file?(target_path)
          Digest::SHA256.file(target_path).hexdigest
        end
      rescue Errno::ENOENT
        nil
      end

      def size_for(id)
        audit = @target.audit_for(id) if @target.respond_to?(:audit_for)
        return audit["size"] if audit&.dig("size")

        target_path = @target.path(id) if @target.respond_to?(:path)
        target_path.size if target_path && File.file?(target_path)
      rescue Errno::ENOENT
        nil
      end
    end
  end
end
