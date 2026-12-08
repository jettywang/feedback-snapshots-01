require 'spec_helper'

# Regression coverage for recursive extension decoding boundaries.
#
# A recursive extension's unpacker receives the same streaming Unpacker and
# reads the inner MessagePack from it. The ext header declares the exact
# payload length, so those reads must be confined to that payload window:
# a truncated inner value must raise instead of consuming the bytes of the
# following outer message. Streaming and one-shot entry points share the
# same C read path and therefore the same boundary.
describe MessagePack::Factory do
  TYPE = 0x40
  POINT_TYPE = 0x41

  class BoundaryBox
    attr_reader :value

    def initialize(value)
      @value = value
    end

    def ==(other)
      other.is_a?(BoundaryBox) && @value == other.value
    end
  end

  BoundaryPoint = Struct.new(:x, :y)

  class CountingRecorder
    attr_accessor :calls

    def initialize
      @calls = 0
    end

    def proc(&block)
      recorder = self
      ->(unpacker) { recorder.calls += 1; block.call(unpacker) }
    end
  end

  def box_factory(recorder = CountingRecorder.new)
    factory = MessagePack::Factory.new
    factory.register_type(
      TYPE,
      BoundaryBox,
      packer: ->(box, packer) { packer.write(box.value) },
      unpacker: recorder.proc { |u| BoundaryBox.new(u.read) },
      recursive: true,
    )
    [factory, recorder]
  end

  def point_factory(recorder = CountingRecorder.new)
    factory = MessagePack::Factory.new
    factory.register_type(
      POINT_TYPE,
      BoundaryPoint,
      packer: ->(point, packer) { packer.write(point.x); packer.write(point.y) },
      unpacker: recorder.proc { |u| BoundaryPoint.new(u.read, u.read) },
      recursive: true,
    )
    [factory, recorder]
  end

  def ext_frame(type, payload)
    t = [type].pack('c')
    case payload.bytesize
    when 1 then "\xd4".b + t + payload
    when 2 then "\xd5".b + t + payload
    when 4 then "\xd6".b + t + payload
    when 8 then "\xd7".b + t + payload
    when 16 then "\xd8".b + t + payload
    when 0...0xff then "\xc7".b + [payload.bytesize].pack('C') + t + payload
    else "\xc8".b + [payload.bytesize].pack('n') + t + payload
    end
  end

  def consumed_range(unpacker, total)
    remaining = unpacker.buffer.size
    [total - remaining, remaining]
  end

  describe 'healthy recursive extensions' do
    it 'round-trips depth 1 and keeps the following outer message in streaming reads' do
      factory, recorder = box_factory
      stream = factory.dump(BoundaryBox.new([1, 2, 3])) + MessagePack.pack(42)

      unpacker = factory.unpacker
      unpacker.feed(stream)

      expect(unpacker.read).to eq(BoundaryBox.new([1, 2, 3]))
      expect(recorder.calls).to eq(1)
      expect(consumed_range(unpacker, stream.bytesize)).to eq([6, 1])

      expect(unpacker.read).to eq(42)
      expect(consumed_range(unpacker, stream.bytesize)).to eq([7, 0])
    end

    it 'round-trips nested depth 2 and depth 3 with one callback per level' do
      factory, recorder = box_factory
      payload2 = factory.dump(BoundaryBox.new(BoundaryBox.new([7, 8])))
      expect(factory.load(payload2)).to eq(BoundaryBox.new(BoundaryBox.new([7, 8])))
      expect(recorder.calls).to eq(2)

      factory3, recorder3 = box_factory
      payload3 = factory3.dump(BoundaryBox.new(BoundaryBox.new(BoundaryBox.new('deep'))))
      expect(factory3.load(payload3)).to eq(
        BoundaryBox.new(BoundaryBox.new(BoundaryBox.new('deep')))
      )
      expect(recorder3.calls).to eq(3)
    end

    it 'supports a callback that performs several reads covering the whole payload' do
      point = BoundaryPoint.new(12, 34)

      factory, recorder = point_factory
      expect(factory.load(factory.dump(point))).to eq(point)
      expect(recorder.calls).to eq(1)

      factory2, recorder2 = point_factory
      stream = factory2.dump(point) + MessagePack.pack('Z')
      unpacker = factory2.unpacker
      unpacker.feed(stream)
      expect(unpacker.read).to eq(point)
      expect(recorder2.calls).to eq(1)
      expect(unpacker.read).to eq('Z')
    end

    it 'yields both outer messages through #each' do
      factory, _recorder = box_factory
      stream = factory.dump(BoundaryBox.new([1])) + MessagePack.pack({ 'ok' => true })
      unpacker = factory.unpacker
      unpacker.feed(stream)
      expect(unpacker.each.to_a).to eq([BoundaryBox.new([1]), { 'ok' => true }])
    end
  end

  describe 'truncated inner payloads' do
    # c7 03 40 | 93 01 02 | 2a
    # ext8 type 0x40, payload declares 3 bytes: fixarray3 with only two
    # elements; the adjacent outer fixint 42 used to be read as element 3.
    let(:spill_int_sample) { "\xc7\x03\x40\x93\x01\x02\x2a".b }
    let(:spill_string_sample) do
      ext_frame(TYPE, [0x93, 0x01, 0x02].pack('C*')) + MessagePack.pack('Z')
    end

    it 'raises EOFError on one-shot load instead of returning a forged array' do
      factory, recorder = box_factory
      expect { factory.load(spill_int_sample) }.to raise_error(EOFError)
      expect(recorder.calls).to eq(1)

      factory2, recorder2 = box_factory
      expect { factory2.load(spill_string_sample) }.to raise_error(EOFError)
      expect(recorder2.calls).to eq(1)
    end

    it 'stops the streaming read exactly at the ext frame end and keeps the outer object' do
      factory, recorder = box_factory
      unpacker = factory.unpacker
      unpacker.feed(spill_int_sample)

      expect { unpacker.read }.to raise_error(EOFError)
      expect(recorder.calls).to eq(1)
      expect(consumed_range(unpacker, spill_int_sample.bytesize)).to eq([6, 1])

      # The untouched outer message is still readable after the boundary error.
      expect(unpacker.read).to eq(42)
      expect(consumed_range(unpacker, spill_int_sample.bytesize)).to eq([7, 0])
    end

    it 'protects a string outer object from being swallowed as the last inner item' do
      factory, _recorder = box_factory
      unpacker = factory.unpacker
      unpacker.feed(spill_string_sample)

      expect { unpacker.read }.to raise_error(EOFError)
      expect(consumed_range(unpacker, spill_string_sample.bytesize)).to eq([6, 2])
      expect(unpacker.read).to eq('Z')
    end

    it 'reports a partial multi-byte header truncation and aligns to the frame end' do
      # d5 40 | dc 00 | 2a : fixext2 payload is the first two bytes of an
      # array16 header whose 2-byte count is incomplete.
      sample = "\xd5\x40\xdc\x00\x2a".b
      factory, _recorder = box_factory
      unpacker = factory.unpacker
      unpacker.feed(sample)

      expect { unpacker.read }.to raise_error(EOFError)
      expect(consumed_range(unpacker, sample.bytesize)).to eq([4, 1])
      expect(unpacker.read).to eq(42)
    end

    it 'raises MalformedFormatError for an invalid byte inside the payload' do
      sample = "\xd4\x40\xc1\x2a".b # fixext1 payload 0xc1 (invalid) + outer 42
      factory, recorder = box_factory
      unpacker = factory.unpacker
      unpacker.feed(sample)

      expect { unpacker.read }.to raise_error(MessagePack::MalformedFormatError)
      expect(recorder.calls).to eq(1)
      expect(consumed_range(unpacker, sample.bytesize)).to eq([3, 1])
      expect(unpacker.read).to eq(42)
    end

    it 'enforces the boundary through nested recursive levels' do
      seed = [0x93, 0x01, 0x02].pack('C*')
      depth2 = ext_frame(TYPE, ext_frame(TYPE, seed)) + [0x2a].pack('C')
      depth2_frame_end = ext_frame(TYPE, ext_frame(TYPE, seed)).bytesize

      factory, recorder = box_factory
      unpacker = factory.unpacker
      unpacker.feed(depth2)

      expect { unpacker.read }.to raise_error(EOFError)
      expect(recorder.calls).to eq(2)
      expect(consumed_range(unpacker, depth2.bytesize)).to eq([depth2_frame_end, 1])
      expect(unpacker.read).to eq(42)

      seed3 = [0x93, 0x01].pack('C*')
      depth3_msg = ext_frame(TYPE, ext_frame(TYPE, ext_frame(TYPE, seed3)))
      depth3 = depth3_msg + [0x2a].pack('C')

      factory3, recorder3 = box_factory
      unpacker3 = factory3.unpacker
      unpacker3.feed(depth3)
      expect { unpacker3.read }.to raise_error(EOFError)
      expect(recorder3.calls).to eq(3)
      expect(consumed_range(unpacker3, depth3.bytesize)).to eq([depth3_msg.bytesize, 1])
      expect(unpacker3.read).to eq(42)
    end
  end

  describe 'input segmentation' do
    it 'gives identical errors and consumed ranges for whole and byte-wise feeds' do
      sample = "\xc7\x03\x40\x93\x01\x02\x2a".b
      ranges = []

      schemes = [
        [sample],
        sample.bytes.map { |b| b.chr.force_encoding(Encoding::ASCII_8BIT) },
      ]
      schemes.each do |chunks|
        factory, recorder = box_factory
        unpacker = factory.unpacker
        chunks.each { |chunk| unpacker.feed(chunk) }

        expect { unpacker.read }.to raise_error(EOFError)
        ranges << consumed_range(unpacker, sample.bytesize)
        expect(recorder.calls).to eq(1)
        expect(unpacker.read).to eq(42)
      end

      expect(ranges.uniq).to eq([[6, 1]])
    end

    it 'keeps one-shot MessagePack.unpack on the default factory bounded' do
      MessagePack::DefaultFactory.register_type(
        0x7e,
        Class.new,
        recursive: true,
        unpacker: ->(u) { u.read },
      )
      sample = "\xc7\x02\x7e\x93\x01\x2a".b # array3 with one element in a 2-byte payload
      expect { MessagePack.unpack(sample) }.to raise_error(EOFError)
    end
  end
end
