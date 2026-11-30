# frozen_string_literal: true

require 'json'

module Lograge
  module Correlation
    # Default evidence sink. Emits each piece of correlation evidence as its
    # own JSON line through the same logger that receives the compact request
    # line, so the single line stays minimal while the evidence remains
    # independently inspectable.
    class LogSink
      def initialize(logger: nil, log_level: :info)
        @logger = logger
        @log_level = log_level
      end

      def call(record)
        target_logger.send(@log_level, JSON.generate(record))
      end

      private

      def target_logger
        @logger || Lograge.logger
      end
    end
  end
end
