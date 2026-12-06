# frozen_string_literal: true

require 'rack/lint'

module Rack
  module Test
    # Records what each layer of a Rack stack observes for a request, so
    # contract specs can attribute a failure to encoding, body reading, or
    # media type selection instead of only comparing displayed values.
    class FormContractLog
      Entry = Struct.new(:layer, :content_type, :bytes, :position, :fields, keyword_init: true)

      attr_reader :entries

      def initialize
        @entries = []
      end

      def record(entry)
        @entries << entry
      end

      def last_for(layer)
        @entries.reverse_each.find { |entry| entry.layer == layer }
      end
    end

    # Preprocessing middleware: reads the first READ_AHEAD bytes of the
    # request body, records what it saw and how far it read, then rewinds
    # and hands the untouched body to the business layer.
    class FormContractPreprocessor
      READ_AHEAD = 24

      def initialize(app, log)
        @app = app
        @log = log
      end

      def call(env)
        input = env['rack.input']
        head = input.read(READ_AHEAD) || ''.b
        @log.record(FormContractLog::Entry.new(
          layer: :preprocessor,
          content_type: env['CONTENT_TYPE'],
          bytes: head,
          position: head.bytesize
        ))
        input.rewind
        @app.call(env)
      end
    end

    # Broken preprocessing middleware kept as a contract control: it
    # percent-encodes every form value a second time before handing the
    # body downstream.
    class ReEncodingFormContractPreprocessor
      def initialize(app, log)
        @app = app
        @log = log
      end

      def call(env)
        body = env['rack.input'].read
        env['rack.input'].rewind
        @log.record(FormContractLog::Entry.new(
          layer: :preprocessor,
          content_type: env['CONTENT_TYPE'],
          bytes: body,
          position: body.bytesize
        ))
        reencoded = body.split('&', -1).map do |pair|
          key, separator, value = pair.partition('=')
          separator.empty? ? pair : "#{key}=#{Rack::Utils.escape(value)}"
        end.join('&')
        env['rack.input'] = StringIO.new(reencoded)
        env['CONTENT_LENGTH'] = reencoded.bytesize.to_s
        @app.call(env)
      end
    end

    # Business application: parses the form fields, records the media type
    # it selected, the exact body bytes it saw, and the parsed fields, then
    # renders the note field for display. When defensive_unescape is set it
    # unescapes the displayed value, which can mask a double-encoded body.
    class FormContractBusinessApp
      def initialize(log, defensive_unescape: false)
        @log = log
        @defensive_unescape = defensive_unescape
      end

      def call(env)
        request = Rack::Request.new(env)
        raw = request.body.read
        env['rack.input'] = StringIO.new(raw)
        fields = request.POST
        @log.record(FormContractLog::Entry.new(
          layer: :business,
          content_type: env['CONTENT_TYPE'],
          bytes: raw,
          position: raw.bytesize,
          fields: fields
        ))
        note = fields['note'].to_s
        note = Rack::Utils.unescape(note) if @defensive_unescape
        sequence = request.cookies['contract-seq'].to_i + 1
        [200, { 'content-type' => 'text/plain', 'set-cookie' => "contract-seq=#{sequence}; path=/" }, [note]]
      end
    end
  end
end
