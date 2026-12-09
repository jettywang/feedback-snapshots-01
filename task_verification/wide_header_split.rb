require 'msgpack'
def hx(s); s.gsub(/\s+/,'').scan(/../).map{|b| b.to_i(16)}.pack('C*'); end
# array16 N=3: dc 00 03 + 01 02 03
full_a = hx('dc 00 03 01 02 03')
[1,2].each do |cut|
  u = MessagePack::Unpacker.new; u.feed(full_a.byteslice(0,cut))
  begin; u.read_array_header; raise 'expected EOF'; rescue EOFError; end
  u.feed(full_a.byteslice(cut, full_a.bytesize-cut))
  n = u.read_array_header
  items = n.times.map { u.read }
  puts "array16 cut=#{cut}: n=#{n} items=#{items.inspect} residual=#{u.buffer.size} -> #{[n,items,u.buffer.size]==[3,[1,2,3],0] ? 'OK':'WRONG'}"
end
# map16 N=1: de 00 01 + a1 6b (k) + 01 (v)
full_m = hx('de 00 01 a1 6b 01')
[1,2].each do |cut|
  u = MessagePack::Unpacker.new; u.feed(full_m.byteslice(0,cut))
  begin; u.read_map_header; raise 'expected EOF'; rescue EOFError; end
  u.feed(full_m.byteslice(cut, full_m.bytesize-cut))
  n = u.read_map_header
  k = u.read; v = u.read
  puts "map16 cut=#{cut}: n=#{n} k=#{k.inspect} v=#{v.inspect} residual=#{u.buffer.size} -> #{[n,k,v,u.buffer.size]==[1,'k',1,0] ? 'OK':'WRONG'}"
end
