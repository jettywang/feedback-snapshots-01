# frozen_string_literal: true

require 'tmpdir'

RSpec.describe SmarterCSV::Appender do
  let(:workdir) { Dir.mktmpdir('smarter_csv_appender', ENV.fetch('TMPDIR', nil)) }

  after { FileUtils.remove_entry(workdir) if File.directory?(workdir) }

  # Fixture A: comma-separated, explicit UTF-8 BOM, a multiline quoted field whose
  # last logical record only ends after the closing quote. Created through the real
  # Writer so the bytes reflect SmarterCSV's own output.
  let(:file_a) { File.join(workdir, 'orders_a.csv') }

  # Fixture B: semicolon-separated, a different column order than A, and an embedded
  # newline in the first data row. No BOM here to prove the two formats are independent.
  let(:file_b) { File.join(workdir, 'orders_b.csv') }

  def build_file_a!
    SmarterCSV.generate(file_a, write_bom: true, headers: %i[id name note]) do |csv|
      csv << { id: 1, name: 'Ada', note: "line one\nline two" }
      csv << { id: 2, name: 'Linus', note: 'plain' }
    end
  end

  def build_file_b!
    SmarterCSV.generate(file_b, col_sep: ';', headers: %i[note name id]) do |csv|
      csv << { id: 10, name: 'Grace', note: "multi\nline" }
      csv << { id: 11, name: 'Dennis', note: 'ok' }
    end
  end

  def bom?(path)
    File.binread(path, 3).bytes == [0xEF, 0xBB, 0xBF]
  end

  describe 'preflight against the real file boundary' do
    it 'detects the BOM, separators, header order and the exact last-record endpoint' do
      build_file_a!
      original_bytes = File.binread(file_a)

      appender = SmarterCSV::Appender.new(file_a)

      expect(appender.preflight[:bom]).to be(true)
      expect(appender.preflight[:append_offset]).to eq(original_bytes.bytesize)
      expect(appender.preflight[:header_fields]).to eq(3)
      expect(appender.preflight[:data_records]).to eq(2)
      expect(appender.headers).to eq(%i[id name note])
      expect(appender.col_sep).to eq(',')

      # The multiline record: endpoint is past the physical newline embedded in quotes.
      embedded_newline_pos = original_bytes.index("line one\nline two")
      expect(embedded_newline_pos).not_to be_nil
      expect(appender.preflight[:append_offset]).to be > embedded_newline_pos
    end

    it 'adopts the alternate separator and column order of the second file' do
      build_file_b!
      appender = SmarterCSV::Appender.new(file_b)

      expect(appender.preflight[:bom]).to be(false)
      expect(appender.col_sep).to eq(';')
      expect(appender.headers).to eq(%i[note name id])
      expect(appender.preflight[:header_fields]).to eq(3)
    end

    it 'rereads the same headers and values the consumer sees' do
      build_file_a!
      SmarterCSV::Appender.new(file_a) # preflight only

      rows = SmarterCSV.process(file_a)
      expect(rows.first).to eq({ id: 1, name: 'Ada', note: "line one\nline two" })
      expect(rows.last).to eq({ id: 2, name: 'Linus', note: 'plain' })
    end
  end

  describe 'scenario 1: a normal append' do
    it 'appends reordered and string-keyed rows while keeping every original byte' do
      build_file_a!
      build_file_b!
      original_a = File.binread(file_a)
      original_b = File.binread(file_b)

      # Upstream passes keys in a different order; the appender must realign them.
      SmarterCSV.append(file_a) do |csv|
        csv << { note: 'shuffled', id: 3, name: 'Matz' }
        csv << { 'id' => 4, 'name' => 'Yukihiro', 'note' => 'string keys' }
      end

      after_a = File.binread(file_a)
      expect(after_a.bytesize).to eq(original_a.bytesize + "3,Matz,shuffled\n".bytesize + "4,Yukihiro,string keys\n".bytesize)
      # Prefix bytes are bit-identical — the existing file is never rewritten.
      expect(after_a.byteslice(0, original_a.bytesize)).to eq(original_a)
      expect(after_a.byteslice(original_a.bytesize..)).to eq("3,Matz,shuffled\n4,Yukihiro,string keys\n")
      expect(bom?(file_a)).to be(true)

      # Reread through the consumer: header unchanged, multiline history intact, new rows aligned.
      rows = SmarterCSV.process(file_a)
      expect(rows.map { |row| row[:id] }).to eq([1, 2, 3, 4])
      expect(rows.first[:note]).to eq("line one\nline two")
      expect(rows.last).to eq({ id: 4, name: 'Yukihiro', note: 'string keys' })

      # Second file keeps its own semicolon format and note-first column order.
      SmarterCSV.append(file_b) do |csv|
        csv << { id: 12, name: 'Alan', note: 'new' }
      end
      after_b = File.binread(file_b)
      expect(after_b.byteslice(0, original_b.bytesize)).to eq(original_b)
      expect(after_b.end_with?("new;Alan;12\n")).to be(true)
      expect(SmarterCSV.process(file_b).last).to eq({ note: 'new', name: 'Alan', id: 12 })
    end

    it 'explicit headers may impose a different equivalent column order' do
      build_file_a!
      SmarterCSV.append(file_a, headers: %i[note id name]) do |csv|
        csv << { id: 5, name: 'Rear', note: 'ordered' }
      end

      expect(File.binread(file_a).end_with?("ordered,5,Rear\n")).to be(true)
    end
  end

  describe 'scenario 2: another writer moved to a new location after preflight' do
    it 'refuses to write when the path points at a replaced inode' do
      build_file_a!
      replacement = File.join(workdir, 'replacement.csv')

      appender = SmarterCSV::Appender.new(file_a)
      appender << { id: 9, name: 'Late', note: 'x' }

      # External process rotates the file onto a new inode before we commit.
      File.write(replacement, "id,name,note\n100,Other,elsewhere\n")
      File.rename(replacement, file_a)

      expect { appender.finalize }
        .to raise_error(SmarterCSV::FileChangedDuringAppend, /replaced or moved/)

      # Nothing from the refused append reached either file.
      expect(SmarterCSV.process(file_a).map { |row| row[:id] }).to eq([100])
    end

    it 'refuses to write when the file was extended after the pre-check' do
      build_file_a!
      appender = SmarterCSV::Appender.new(file_a)
      appender << { id: 9, name: 'Late', note: 'x' }

      # Another writer appends a row, moving the real endpoint past our snapshot.
      File.open(file_a, 'ab') { |handle| handle.write("99,Racer,external\n") }

      expect { appender.finalize }
        .to raise_error(SmarterCSV::FileChangedDuringAppend, /changed \(size\/mtime\)/)

      rows = SmarterCSV.process(file_a)
      expect(rows.map { |row| row[:id] }).to eq([1, 2, 99])
    end
  end

  describe 'scenario 3: an incomplete historical tail' do
    it 'rejects an unclosed quoted field without writing' do
      build_file_a!
      original = File.binread(file_a)
      # Simulate a crashed writer: quote opened, embedded newline, no closing quote.
      File.open(file_a, 'ab') { |handle| handle.write("3,Broken,\"unterminated\n") }

      expect { SmarterCSV::Appender.new(file_a) }
        .to raise_error(SmarterCSV::IncompleteRecord, /unclosed quoted field|Unclosed quoted field/)

      expect(File.binread(file_a)).to eq(original + "3,Broken,\"unterminated\n")
    end

    it 'rejects dangling bytes after the last row separator' do
      build_file_a!
      File.open(file_a, 'ab') { |handle| handle.write('dangling') }

      expect { SmarterCSV::Appender.new(file_a) }
        .to raise_error(SmarterCSV::IncompleteRecord, /dangling byte/)
    end

    it 'rejects a blank line after the last complete record' do
      build_file_a!
      File.open(file_a, 'ab') { |handle| handle.write("\n") }

      expect { SmarterCSV::Appender.new(file_a) }
        .to raise_error(SmarterCSV::IncompleteRecord, /blank line after the last complete record/)
    end

    it 'honors a CRLF row separator and finds the endpoint after the final CRLF' do
      crlf_path = File.join(workdir, 'crlf.csv')
      SmarterCSV.generate(crlf_path, row_sep: "\r\n") do |csv|
        csv << { name: 'Alice', age: 30 }
      end
      bytes = File.binread(crlf_path)
      expect(bytes.end_with?("\r\n")).to be(true)

      SmarterCSV.append(crlf_path) { |csv| csv << { name: 'Bob', age: 25 } }
      expect(File.binread(crlf_path).end_with?("Bob,25\r\n")).to be(true)
      expect(SmarterCSV.process(crlf_path).last).to eq({ name: 'Bob', age: 25 })
    end

    it 'fills missing keys with empty fields aligned to the file columns' do
      build_file_a!
      SmarterCSV.append(file_a) { |csv| csv << { id: 6, note: 'no name' } }

      expect(File.binread(file_a).end_with?("6,,no name\n")).to be(true)
      expect(SmarterCSV.process(file_a).last).to eq({ id: 6, note: 'no name' })
    end

    it 'adopts an explicitly supplied custom quote character for new rows' do
      quote_path = File.join(workdir, 'quoted.csv')
      SmarterCSV.generate(quote_path, quote_char: "'") do |csv|
        csv << { name: "O'Reilly", note: 'n' }
      end

      SmarterCSV.append(quote_path, quote_char: "'") do |csv|
        csv << { name: "it's fine", note: 'a,b' }
      end

      expect(File.binread(quote_path).end_with?("'it''s fine','a,b'\n")).to be(true)
      expect(SmarterCSV.process(quote_path, quote_char: "'").last).to eq({ name: "it's fine", note: 'a,b' })
    end

    it 'rejects a historical row whose column count does not match the header' do
      build_file_a!
      File.open(file_a, 'ab') { |handle| handle.write("6,OnlyTwoCols\n") }

      expect { SmarterCSV::Appender.new(file_a) }
        .to raise_error(SmarterCSV::IncompatibleColumns, /has 2 fields but the header has 3/)
    end
  end

  describe 'incompatible incoming data is never silently written' do
    it 'rejects unknown keys' do
      build_file_a!
      expect do
        SmarterCSV.append(file_a) do |csv|
          csv << { id: 7, name: 'Nope', note: 'x', surprise: 'extra' }
        end
      end.to raise_error(SmarterCSV::IncompatibleColumns, /keys not present.*:surprise/)

      expect(SmarterCSV.process(file_a).map { |row| row[:id] }).to eq([1, 2])
    end

    it 'rejects explicit headers whose column set differs from the file' do
      build_file_a!
      expect { SmarterCSV::Appender.new(file_a, headers: %i[id name other]) }
        .to raise_error(SmarterCSV::IncompatibleColumns, /do not match the file headers/)
    end

    it 'rejects map_headers because the existing header line must not change' do
      build_file_a!
      expect { SmarterCSV::Appender.new(file_a, map_headers: { id: :identifier }) }
        .to raise_error(SmarterCSV::ValidationError, /map_headers cannot be used/)
    end
  end

  describe 'new and empty files keep the original Writer behavior' do
    it 'creates a missing file with header, BOM and discovered headers' do
      new_path = File.join(workdir, 'fresh.csv')
      SmarterCSV.append(new_path, write_bom: true) do |csv|
        csv << { name: 'Alice', age: 30 }
      end

      bytes = File.binread(new_path)
      expect(bytes.byteslice(0, 3)).to eq("\xEF\xBB\xBF".b)
      expect(bytes).to eq("\xEF\xBB\xBFname,age\nAlice,30\n".b)
      expect(SmarterCSV.process(new_path)).to eq([{ name: 'Alice', age: 30 }])
    end

    it 'treats an empty existing file as a new file' do
      empty_path = File.join(workdir, 'empty.csv')
      File.write(empty_path, '')
      SmarterCSV.append(empty_path) do |csv|
        csv << { name: 'Bob' }
      end

      expect(File.read(empty_path)).to eq("name\nBob\n")
    end
  end

  describe 'atomicity of the commit' do
    it 'supports repeated append cycles, each re-verifying the new boundary' do
      build_file_a!
      3.times do |index|
        SmarterCSV.append(file_a) { |csv| csv << { id: 10 + index, name: "N#{index}", note: 'batch' } }
      end

      expect(SmarterCSV.process(file_a).map { |row| row[:id] }).to eq([1, 2, 10, 11, 12])
      expect(bom?(file_a)).to be(true)
    end

    it 'buffers rows before finalize so readers only see complete records' do
      build_file_a!
      original = File.binread(file_a)
      appender = SmarterCSV::Appender.new(file_a)
      appender << { id: 8, name: 'Buffered', note: 'not on disk yet' }

      # Before finalize the on-disk file is untouched even though rows were handed in.
      expect(File.binread(file_a)).to eq(original)

      appender.finalize
      expect(File.binread(file_a).end_with?("8,Buffered,not on disk yet\n")).to be(true)
    end

    it 'rejects IO objects because boundary verification needs a re-openable path' do
      expect { SmarterCSV::Appender.new(StringIO.new) }
        .to raise_error(ArgumentError, /needs a file path/)
    end
  end
end
