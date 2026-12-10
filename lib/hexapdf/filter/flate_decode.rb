# -*- encoding: utf-8; frozen_string_literal: true -*-
#
#--
# This file is part of HexaPDF.
#
# HexaPDF - A Versatile PDF Creation and Manipulation Library For Ruby
# Copyright (C) 2014-2026 Thomas Leitner
#
# HexaPDF is free software: you can redistribute it and/or modify it
# under the terms of the GNU Affero General Public License version 3 as
# published by the Free Software Foundation with the addition of the
# following permission added to Section 15 as permitted in Section 7(a):
# FOR ANY PART OF THE COVERED WORK IN WHICH THE COPYRIGHT IS OWNED BY
# THOMAS LEITNER, THOMAS LEITNER DISCLAIMS THE WARRANTY OF NON
# INFRINGEMENT OF THIRD PARTY RIGHTS.
#
# HexaPDF is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public
# License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with HexaPDF. If not, see <http://www.gnu.org/licenses/>.
#
# The interactive user interfaces in modified source and object code
# versions of HexaPDF must display Appropriate Legal Notices, as required
# under Section 5 of the GNU Affero General Public License version 3.
#
# In accordance with Section 7(b) of the GNU Affero General Public
# License, a covered work must retain the producer line in every PDF that
# is created or manipulated using HexaPDF.
#
# If the GNU Affero General Public License doesn't fit your need,
# commercial licenses are available at <https://gettalong.at/hexapdf/>.
#++

require 'fiber'
require 'zlib'
require 'hexapdf/filter/predictor'
require 'hexapdf/configuration'
require 'hexapdf/error'

module HexaPDF
  module Filter

    # Implements the Deflate filter using the Zlib library.
    #
    # See: HexaPDF::Filter, PDF2.0 s7.4.4
    module FlateDecode

      # The terminal completion receipt for a segmented Flate stream.
      #
      # A receipt is only created once all input segments have been consumed and the Zlib stream
      # has been finalized. It therefore separates *data production* (the chunks yielded by the
      # decoder fiber) from *stream completion*: an intermediate empty output is a normal,
      # non-terminal event while a missing/truncated tail never produces a successful receipt.
      class Completion

        # The Flate stream reached its proper end and the Zlib checksum was verified.
        STATE_COMPLETE = :complete

        # No compressed input was seen. HexaPDF treats a completely empty Flate stream as an
        # empty decoded stream (see #decoder).
        STATE_EMPTY = :empty

        # All input segments were consumed but the Flate stream never reached its proper end
        # marker/checksum, i.e. the tail is missing or the end is corrupt.
        STATE_INCOMPLETE = :incomplete

        # The final verification state, one of STATE_COMPLETE, STATE_EMPTY or STATE_INCOMPLETE.
        attr_reader :state

        # Number of compressed bytes handed to the Zlib inflater.
        attr_reader :bytes_compressed

        # Number of decoded bytes produced by the Zlib inflater.
        attr_reader :bytes_decoded

        # The underlying error when the stream could not be confirmed as complete, or +nil+.
        attr_reader :error

        # Whether a recoverable Zlib error was encountered before finalization and handled via the
        # +filter.flate.on_error+ callback.
        attr_reader :recovered

        def initialize(state:, bytes_compressed: 0, bytes_decoded: 0, error: nil, recovered: false)
          @state = state
          @bytes_compressed = bytes_compressed
          @bytes_decoded = bytes_decoded
          @error = error
          @recovered = recovered
        end

        # Returns +true+ if the Flate stream was fully decoded and verified.
        def complete?
          @state == STATE_COMPLETE
        end

        # Returns +true+ if the input was empty and the empty-stream convention applies.
        def empty?
          @state == STATE_EMPTY
        end

        # Returns +true+ if the stream ended without a complete Flate end.
        def incomplete?
          @state == STATE_INCOMPLETE
        end

        # Returns +true+ if the receipt represents a usable terminal result (complete or
        # legitimately empty). Only this case may be reported as an export completion.
        def successful?
          complete? || empty?
        end

        # Returns a Hash representation of the receipt, useful for logging and verification.
        def to_h
          {state: @state, bytes_compressed: @bytes_compressed, bytes_decoded: @bytes_decoded,
           error: @error&.message, recovered: @recovered}
        end

      end

      # One step of segmented Flate decoding as handed to a consumer/export tool.
      #
      # The status explicitly distinguishes the three observable situations that must not be
      # conflated:
      #
      # * +:preview+:: decoded bytes are available for this segment (a partial preview is valid
      #                data but does not imply completion).
      # * +:empty+::  this segment produced no decoded output yet. This is common while feeding a
      #                compressed stream in small chunks and is always temporary.
      # * +:complete+:: the stream reached its verified end; +#receipt+ is the completion receipt.
      # * +:error+::   the stream could not be completed (e.g. a genuinely missing tail);
      #                +#error+ carries the HexaPDF::FilterError and +#receipt+ the verdict.
      class Segment

        # Decoded preview/output bytes are available.
        STATUS_PREVIEW = :preview

        # This segment produced no output yet (temporary).
        STATUS_EMPTY = :empty

        # The stream completed and was verified.
        STATUS_COMPLETE = :complete

        # The stream failed to complete.
        STATUS_ERROR = :error

        attr_reader :status, :data, :error, :receipt, :index

        def initialize(status, data: ''.b, error: nil, receipt: nil, index: nil)
          @status = status
          @data = data
          @error = error
          @receipt = receipt
          @index = index
        end

        # Creates a +:preview+ segment carrying decoded +data+.
        def self.preview(data, index: nil)
          new(STATUS_PREVIEW, data: data.b, index: index)
        end

        # Creates a temporary +:empty+ segment.
        def self.empty(index: nil)
          new(STATUS_EMPTY, data: ''.b, index: index)
        end

        # Creates the terminal +:complete+ segment with the given completion +receipt+.
        def self.complete(receipt = nil, data: ''.b, index: nil)
          new(STATUS_COMPLETE, data: data.b, receipt: receipt, index: index)
        end

        # Creates the terminal +:error+ segment carrying the decoding +error+ and +receipt+.
        def self.error(error, receipt: nil, index: nil)
          new(STATUS_ERROR, data: ''.b, error: error, receipt: receipt, index: index)
        end

        def preview?
          @status == STATUS_PREVIEW
        end

        def empty?
          @status == STATUS_EMPTY
        end

        def complete?
          @status == STATUS_COMPLETE
        end

        def error?
          @status == STATUS_ERROR
        end

        # Returns +true+ for the terminal +:complete+ and +:error+ statuses.
        def terminal?
          complete? || error?
        end

      end

      # The Fiber returned by #decoder that additionally exposes the #completion receipt once the
      # source has been fully consumed.
      #
      # While the fiber is still alive (e.g. a consumer only took the first preview chunk),
      # #completion is +nil+ because no final verdict exists yet.
      class DecoderFiber < Fiber

        # The Completion receipt, or +nil+ until the fiber has been finalized.
        attr_accessor :completion

      end

      # See HexaPDF::Filter
      #
      # The decoder also handles the case of an empty string not deflated to a correct flate stream
      # but just output as an empty string.
      #
      # The returned DecoderFiber yields decoded chunks exactly like a regular filter fiber
      # (including empty strings produced while more compressed input is buffered). After the
      # source is exhausted and the fiber has run to completion, its
      # HexaPDF::Filter::FlateDecode::DecoderFiber#completion attribute holds a Completion receipt
      # stating whether the Flate stream was verified complete, was empty, or lacked its tail.
      # The historical best-effort behavior governed by the
      # +filter.flate.on_error+ configuration option is unchanged.
      def self.decoder(source, options = nil)
        fib = DecoderFiber.new do
          inflater = Zlib::Inflate.new
          error_raised = nil

          while source.alive? && (data = source.resume)
            next if data.empty?
            begin
              Fiber.yield(inflater.inflate(data))
            rescue Zlib::DataError, Zlib::BufError => e
              # Only swallow the error if it appears at the end of the stream
              if error_raised || HexaPDF::GlobalConfiguration['filter.flate.on_error'].call(inflater, e)
                fib.completion = incomplete_receipt(inflater, e, recovered: !error_raised.nil?)
                raise FilterError, "Problem while decoding Flate encoded stream: #{e}"
              else
                Fiber.yield(inflater.flush_next_out)
                error_raised = e
              end
            end
          end

          begin
            if inflater.total_in == 0
              data = nil
              fib.completion = Completion.new(state: Completion::STATE_EMPTY)
            else
              trailing = inflater.finish
              data = (trailing.nil? || trailing.empty?) ? nil : trailing
              if inflater.stream_end?
                fib.completion = Completion.new(state: Completion::STATE_COMPLETE,
                                                bytes_compressed: inflater.total_in,
                                                bytes_decoded: inflater.total_out,
                                                recovered: !error_raised.nil?)
              else
                error = FilterError.new("Flate encoded stream is missing its complete end marker or checksum")
                fib.completion = Completion.new(state: Completion::STATE_INCOMPLETE,
                                                bytes_compressed: inflater.total_in,
                                                bytes_decoded: inflater.total_out,
                                                error: error,
                                                recovered: !error_raised.nil?)
              end
            end
            inflater.close
            data
          rescue Zlib::DataError, Zlib::BufError => e
            if HexaPDF::GlobalConfiguration['filter.flate.on_error'].call(inflater, e)
              fib.completion = incomplete_receipt(inflater, e, recovered: !error_raised.nil?)
              raise FilterError, "Problem while decoding Flate encoded stream: #{e}"
            else
              fib.completion = incomplete_receipt(inflater, e, recovered: true)
              Fiber.yield(inflater.flush_next_out)
            end
          end
        end

        if options && options[:Predictor]
          Predictor.decoder(fib, options)
        else
          fib
        end
      end

      # Returns an Enumerator that drives the segmented decoder for the given fiber-compatible
      # +source+ and yields Segment events.
      #
      # For every decoded chunk a +:preview+ segment is yielded; an inflation step that produces no
      # output yields a temporary +:empty+ segment and never terminates the iteration. After the
      # source is exhausted exactly one terminal segment is yielded: +:complete+ with a verified
      # Completion receipt for a healthy stream (including the accepted empty-input case), or
      # +:error+ with a HexaPDF::FilterError and an incomplete receipt when the tail is missing or
      # the end is corrupt.
      #
      # The terminal verdict depends only on the complete input and is independent of the chunk
      # sizes used to feed the source or of whether a consumer stopped early after a preview: a
      # consumer that stops before the terminal segment only has preview data and no completion
      # receipt.
      #
      # The +options+ hash is forwarded to the decoder and may contain +:Predictor+ as for
      # #decoder.
      def self.segments(source, options = nil)
        decoder_fiber = decoder(source, options)
        index = 0

        Enumerator.new do |enumerator|
          begin
            while decoder_fiber.alive? && (chunk = decoder_fiber.resume)
              index += 1
              if chunk.empty?
                enumerator << Segment.empty(index: index)
              else
                enumerator << Segment.preview(chunk, index: index)
              end
            end
          rescue HexaPDF::FilterError => error
            receipt = decoder_fiber.is_a?(DecoderFiber) ? decoder_fiber.completion : nil
            enumerator << Segment.error(error, receipt: receipt, index: index + 1)
            next
          end

          receipt = decoder_fiber.is_a?(DecoderFiber) ? decoder_fiber.completion : nil
          if receipt.nil?
            # A wrapping pipeline (e.g. Predictor) without an exposed receipt finished cleanly.
            enumerator << Segment.complete(index: index + 1)
          elsif receipt.successful?
            enumerator << Segment.complete(receipt, index: index + 1)
          else
            error = receipt.error ||
              FilterError.new("Problem while decoding Flate encoded stream: #{receipt.error&.message}")
            enumerator << Segment.error(error, receipt: receipt, index: index + 1)
          end
        end
      end

      # Decodes the complete segmented Flate +source+ into one binary string using the
      # status-aware contract.
      #
      # Intermediate empty outputs are ignored and preview chunks are concatenated. A stream whose
      # tail is missing or whose end cannot be verified raises HexaPDF::FilterError once the source
      # is exhausted, instead of silently returning a partial preview. This is the strict export
      # entry point; the fiber-based #decoder keeps the historical, configuration-controlled
      # best-effort behavior for pipeline compatibility.
      def self.decode(source, options = nil)
        result = ''.b
        failure = nil
        segments(source, options).each do |segment|
          case segment.status
          when Segment::STATUS_PREVIEW
            result << segment.data
          when Segment::STATUS_COMPLETE
            result << segment.data unless segment.data.empty?
          when Segment::STATUS_ERROR
            failure = segment.error
          end
        end
        raise failure if failure

        result
      end

      # Builds an incomplete Completion receipt for a Zlib error path.
      def self.incomplete_receipt(inflater, error, recovered:) # :nodoc:
        Completion.new(state: Completion::STATE_INCOMPLETE,
                       bytes_compressed: inflater.total_in,
                       bytes_decoded: inflater.total_out,
                       error: FilterError.new("Problem while decoding Flate encoded stream: #{error}"),
                       recovered: recovered)
      end
      private_class_method :incomplete_receipt

      # See HexaPDF::Filter
      def self.encoder(source, options = nil)
        if options && options[:Predictor]
          source = Predictor.encoder(source, options)
        end

        Fiber.new do
          deflater = Zlib::Deflate.new(HexaPDF::GlobalConfiguration['filter.flate.compression'],
                                       Zlib::MAX_WBITS,
                                       HexaPDF::GlobalConfiguration['filter.flate.memory'])
          while source.alive? && (data = source.resume)
            data = deflater.deflate(data)
            Fiber.yield(data)
          end
          data = deflater.finish
          deflater.close
          data
        end
      end

    end

  end
end
