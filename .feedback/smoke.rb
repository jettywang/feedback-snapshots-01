require 'rubygems/package'; require 'stringio'
s=StringIO.new(''.b); Gem::Package::TarWriter.new(s){ |w| w.add_file_simple('demo',0644,4){ |f| f.write('data') } }; s.rewind; Gem::Package::TarReader.new(s){ |r| raise 'bad baseline' unless r.first.read=='data' }
puts "baseline OK"
