# encoding: ascii-8bit
require 'spec_helper'

# Regression coverage for reading a container header separately and then
# delivering its members one by one (Unpacker#read_array_header /
# read_map_header followed by Unpacker#read).
#
# The header calls only consume the container header; the caller owns the
# element loop. When an inner member is truncated, the EOF raised from the
# member read must leave the parsing bookmark (buffer position plus the
# partially built container stack) consistent: the failure is reported at the
# real member, the batch is never recorded as complete, and feeding the
# missing bytes resumes the same container with the exact element count and
# boundary instead of reinterpreting the tail as fresh top-level objects.
describe MessagePack::Unpacker do
  def hex_bytes(text)
    text.gsub(/\s+/, '').scan(/../).map { |pair| pair.to_i(16) }.pack('C*')
  end

  def read_array_items(unpacker)
    size = unpacker.read_array_header
    items = size.times.map { unpacker.read }
    [size, items]
  end

  def read_map_pairs(unpacker)
    size = unpacker.read_map_header
    pairs = size.times.map { [unpacker.read, unpacker.read] }
    [size, Hash[pairs]]
  end

  describe 'complete containers' do
    it 'delivers arrays item-by-item with the same count, values and boundary as whole read' do
      objects = [
        [],
        [1, 2, 3],
        (1..20).to_a,
        (1..70_000).to_a,
        [[1, 2, 3], { 'a' => [true, false, nil, 'x'], 'b' => { 'c' => [1.5, -7] } }, 'ledger'],
        [{ 'id' => 1, 'fields' => [10, 20] }, { 'id' => 2, 'fields' => [] }],
      ]

      objects.each do |object|
        data = MessagePack.pack(object)
        unpacker = Unpacker.new
        unpacker.feed(data)

        size, items = read_array_items(unpacker)

        expect(size).to eq(object.size)
        expect(items).to eq(object)
        expect(items).to eq(MessagePack.unpack(data))
        expect(unpacker.buffer.size).to eq(0)
      end
    end

    it 'delivers maps as key/value sequences with the same count, values and boundary' do
      objects = [
        {},
        { 'a' => 1, 'b' => 2 },
        { 'accounts' => [[1, 2], { 'k' => 'v' }], 'meta' => { 'ok' => [1, 2] } },
      ]

      objects.each do |object|
        data = MessagePack.pack(object)
        unpacker = Unpacker.new
        unpacker.feed(data)

        size, pairs = read_map_pairs(unpacker)

        expect(size).to eq(object.size)
        expect(pairs).to eq(object)
        expect(pairs).to eq(MessagePack.unpack(data))
        expect(unpacker.buffer.size).to eq(0)
      end
    end

    it 'keeps exact boundaries for concatenated independent documents' do
      batch = [{ 'id' => 1 }, { 'id' => 2 }]
      stream = MessagePack.pack(batch) + MessagePack.pack({ 'next' => true }) + MessagePack.pack([9])

      unpacker = Unpacker.new
      unpacker.feed(stream)

      _size, items = read_array_items(unpacker)
      expect(items).to eq(batch)
      expect(unpacker.read).to eq({ 'next' => true })
      expect(unpacker.read).to eq([9])
      expect(unpacker.buffer.size).to eq(0)
    end
  end

  describe 'truncated inner members' do
    # 93          outer array of 3 ledger members
    # 01          first member: integer 1
    # 92 01       second member: inner array(2) with only its first element
    let(:half_inner) { hex_bytes('93 01 92 01') }

    it 'raises EOFError at the incomplete member and reports only delivered members' do
      unpacker = Unpacker.new
      unpacker.feed(half_inner)

      expect(unpacker.read_array_header).to eq(3)
      expect(unpacker.read).to eq(1)

      expect { unpacker.read }.to raise_error(EOFError, 'end of buffer reached')
      expect(unpacker.buffer.size).to eq(0)

      # A further read without new bytes stays at the same terminal EOF state
      # instead of returning a forged object.
      expect { unpacker.read }.to raise_error(EOFError)
    end

    it 'resumes the same nested array after the missing tail is fed' do
      object = [[1, 2, 3], 99]
      data = MessagePack.pack(object) # 92 93 01 02 03 63
      prefix = data.byteslice(0, 4)  #  92 93 01 02
      tail = data.byteslice(4, data.bytesize - 4) # 03 63

      unpacker = Unpacker.new
      unpacker.feed(prefix)

      expect(unpacker.read_array_header).to eq(2)
      expect { unpacker.read }.to raise_error(EOFError)

      unpacker.feed(tail)
      expect(unpacker.read).to eq([1, 2, 3])
      expect(unpacker.read).to eq(99)
      expect(unpacker.buffer.size).to eq(0)
    end

    it 'resumes a truncated map value while preserving the already read key' do
      object = { 'k' => [1, 2, 3] }
      data = MessagePack.pack(object) # 81 a1 6b 93 01 02 03
      prefix = data.byteslice(0, 6)  #  81 a1 6b 93 01 02
      tail = data.byteslice(6, data.bytesize - 6) # 03

      unpacker = Unpacker.new
      unpacker.feed(prefix)

      expect(unpacker.read_map_header).to eq(1)
      expect(unpacker.read).to eq('k')
      expect { unpacker.read }.to raise_error(EOFError)

      unpacker.feed(tail)
      expect(unpacker.read).to eq([1, 2, 3])
      expect(unpacker.buffer.size).to eq(0)
    end

    it 'makes #skip resume a truncated container with the same boundary as #read' do
      object = [[1, 2, 3], 99]
      data = MessagePack.pack(object)
      prefix = data.byteslice(0, 4)
      tail = data.byteslice(4, data.bytesize - 4)

      unpacker = Unpacker.new
      unpacker.feed(prefix)
      expect { unpacker.skip }.to raise_error(EOFError)

      unpacker.feed(tail)
      expect { unpacker.skip }.not_to raise_error
      # The resumed skip consumes the whole outer container; the tail byte 0x63
      # must not be left behind as a phantom top-level object.
      expect(unpacker.buffer.size).to eq(0)
      expect { unpacker.read }.to raise_error(EOFError)
    end

    it 'keeps the invalid-byte bookmark contract for header readers' do
      unpacker = Unpacker.new
      unpacker.feed(hex_bytes('C1 01'))

      expect { unpacker.read_array_header }.to raise_error(MessagePack::UnpackError)
      expect { unpacker.read }.to raise_error(MessagePack::MalformedFormatError)
    end

    it 'resumes a split array16/map16 header from its cached head bookmark' do
      array16 = hex_bytes('DC 00 03 01 02 03') # array16(3) + 1, 2, 3
      [1, 2].each do |cut|
        unpacker = Unpacker.new
        unpacker.feed(array16.byteslice(0, cut))
        expect { unpacker.read_array_header }.to raise_error(EOFError)
        unpacker.feed(array16.byteslice(cut, array16.bytesize - cut))
        expect(unpacker.read_array_header).to eq(3)
        expect(3.times.map { unpacker.read }).to eq([1, 2, 3])
        expect(unpacker.buffer.size).to eq(0)
      end

      map16 = hex_bytes('DE 00 01 A1 6B 01') # map16(1) + "k" => 1
      [1, 2].each do |cut|
        unpacker = Unpacker.new
        unpacker.feed(map16.byteslice(0, cut))
        expect { unpacker.read_map_header }.to raise_error(EOFError)
        unpacker.feed(map16.byteslice(cut, map16.bytesize - cut))
        expect(unpacker.read_map_header).to eq(1)
        expect(unpacker.read).to eq('k')
        expect(unpacker.read).to eq(1)
        expect(unpacker.buffer.size).to eq(0)
      end
    end

    it 'does not corrupt independent documents after a truncation' do
      bad = Unpacker.new
      bad.feed(half_inner)
      expect { bad.read_array_header }.not_to raise_error
      expect { 3.times { bad.read } }.to raise_error(EOFError)

      # A fresh unpacker for the following independent documents is unaffected.
      good = [ { 'ledger' => [1, 2, 3] }, [10, 20], 'ok', 42 ]
      fresh = Unpacker.new
      fresh.feed(good.map { |value| MessagePack.pack(value) }.join)
      expect(good.map { fresh.read }).to eq(good)

      # reset() discards the damaged progress and reuses the unpacker cleanly.
      bad.reset
      bad.feed(MessagePack.pack({ 'ledger' => [1, 2, 3] }))
      expect(bad.read).to eq({ 'ledger' => [1, 2, 3] })
      expect(bad.buffer.size).to eq(0)
    end
  end

  describe 'every truncation cut of a nested container' do
    [
      [[1, 2, 3], 99],
      [['abc', 'def'], 99],
      { 'k' => [1, 2, 3] },
      [1, { 'a' => [10, 20], 'b' => 'x' }, [3]],
    ].each do |object|
      data = MessagePack.pack(object)
      header_kind = object.is_a?(Hash) ? :map : :array

      it "resumes to the exact object for #{object.inspect[0, 40]} at every cut" do
        (1...data.bytesize).each do |cut|
          prefix = data.byteslice(0, cut)
          suffix = data.byteslice(cut, data.bytesize - cut)
          unpacker = Unpacker.new
          unpacker.feed(prefix)
          tail = [suffix]

          read_one = lambda do
            loop do
              return unpacker.read
            rescue EOFError
              raise if tail[0].nil? || tail[0].empty?
              unpacker.feed(tail[0])
              tail[0] = +''
            end
          end

          begin
            size = header_kind == :array ? unpacker.read_array_header : unpacker.read_map_header
          rescue EOFError
            unpacker.feed(suffix)
            tail[0] = +''
            size = header_kind == :array ? unpacker.read_array_header : unpacker.read_map_header
          end

          if header_kind == :array
            items = size.times.map { read_one.call }
            expect(items).to eq(object)
          else
            pairs = {}
            size.times { pairs[read_one.call] = read_one.call }
            expect(pairs).to eq(object)
          end
          expect(unpacker.buffer.size).to eq(0)
        end
      end
    end
  end
end
