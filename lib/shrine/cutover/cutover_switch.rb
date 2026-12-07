# frozen_string_literal: true

require "json"
require "pathname"
require "time"

class Shrine
  module Cutover
    class CutoverPausedError < Shrine::Error
    end

    # Offline persisted switch for the storage cutover. `active` means new
    # writes use the official `:store` target (the new implementation);
    # `paused` freezes the cutover decision. Read routing for historical
    # records keeps following approved mappings and persisted write receipts
    # regardless of the switch mode.
    class CutoverSwitch
      ACTIVE = "active"
      PAUSED = "paused"
      MODES = [ACTIVE, PAUSED].freeze

      attr_reader :mode, :path, :updated_at, :reason

      def initialize(path:, mode: ACTIVE, reason: nil)
        @path = Pathname(path)
        @mode = mode
        @reason = reason
        @updated_at = Time.now.utc.iso8601(3)
        persist!
      end

      def self.load(path)
        data = JSON.parse(File.read(path))
        switch = allocate
        switch.instance_variable_set(:@path, Pathname(path))
        switch.instance_variable_set(:@mode, data["mode"])
        switch.instance_variable_set(:@updated_at, data["updated_at"])
        switch.instance_variable_set(:@reason, data["reason"])
        switch
      rescue Errno::ENOENT
        new(path: path)
      end

      def active?
        @mode == ACTIVE
      end

      def paused?
        @mode == PAUSED
      end

      def pause!(reason: nil)
        transition!(PAUSED, reason)
      end

      def resume!(reason: nil)
        transition!(ACTIVE, reason)
      end

      # The Shrine storage key that is the official write target while the
      # cutover is active. The `:store` registration is rebound to the new
      # storage implementation by the drill/application initializer.
      def write_target_storage
        :store
      end

      def assert_writes_allowed!
        return if active?

        raise CutoverPausedError,
              "storage cutover switch is paused (#{@path}); new writes to the cutover target are frozen"
      end

      def to_h
        { "mode" => @mode, "updated_at" => @updated_at, "reason" => @reason, "path" => @path.to_s }
      end

      private

      def transition!(new_mode, reason)
        @mode = new_mode
        @reason = reason
        @updated_at = Time.now.utc.iso8601(3)
        persist!
        self
      end

      def persist!
        return unless @path

        @path.dirname.mkpath
        @path.write(JSON.pretty_generate(to_h.except("path")) + "\n")
      end
    end
  end
end
