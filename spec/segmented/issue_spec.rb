# frozen_string_literal: true

# Self-contained: the repo-wide spec_helper requires bundler/pry gems that are not
# installed in this environment. Load the library directly so this spec runs with
# plain `rspec -Ilib spec/segmented/issue_spec.rb`.
require 'smarter_csv'
require 'tmpdir'
require 'digest'

RSpec.describe SmarterCSV::Segmented::Issue do
  let(:public_fields) { %w[record_id name note] }
  let(:internal_fields) { %w[internal_case_id risk_score] }
  let(:frag1) { [{ 'record_id' => 'a1', 'name' => 'Ada', 'note' => 'one', 'internal_case_id' => 'c1', 'risk_score' => 1 }] }
  let(:frag2) { [{ 'record_id' => 'b1', 'name' => 'Bo', 'note' => "x\ny", 'internal_case_id' => 'c2', 'risk_score' => 2 }] }
  let(:frag3) { [{ 'record_id' => 'c1b', 'name' => 'Cy', 'note' => 'three', 'internal_case_id' => 'c3', 'risk_score' => 3 }] }

  let(:work_dir) { Dir.mktmpdir('segmented-issue') }
  let(:target_path) { File.join(work_dir, 'out', 'public.csv') }
  let(:receipt_path) { File.join(work_dir, 'receipts.csv') }

  def envelope(segment, records, total: 3, issue_id: 'P-1')
    { issue_id: issue_id, segment: segment, total_segments: total, records: records }
  end

  def open_issue(total: 3)
    described_class.create(
      work_dir: work_dir, issue_id: 'P-1', total_segments: total,
      public_fields: public_fields, internal_fields: internal_fields, target_path: target_path,
    )
  end

  after { FileUtils.remove_entry(work_dir) if File.exist?(work_dir) }

  describe '.create / .reopen' do
    it 'rejects invalid arguments' do
      expect { open_issue(total: 0) }.to raise_error(ArgumentError)
      expect do
        described_class.create(work_dir: work_dir, issue_id: 'x', total_segments: 1,
                               public_fields: [], target_path: target_path)
      end.to raise_error(ArgumentError)
    end

    it 'refuses to create twice in the same work directory' do
      open_issue
      expect { open_issue }.to raise_error(SmarterCSV::Segmented::Error)
    end

    it 'reopens an existing issue from its journal' do
      open_issue.submit(envelope(1, frag1))
      reopened = described_class.reopen(work_dir)
      expect(reopened.accepted_segments).to eq([1])
      expect(reopened.missing_segments).to eq([2, 3])
    end
  end

  describe '#submit' do
    it 'accepts the first copy and reports remaining gaps from inputs, not output lines' do
      issue = open_issue
      result = issue.submit(envelope(1, frag1))
      expect(result.status).to eq(:accepted)
      expect(result.published?).to be(false)
      expect(result.missing_segments).to eq([2, 3])
      expect(File.exist?(target_path)).to be(false)
    end

    it 'treats an identical replay as a duplicate without rewriting the stage' do
      issue = open_issue
      issue.submit(envelope(1, frag1))
      path = File.join(work_dir, 'stage-seg-0001.jsonl')
      mtime = File.mtime(path)
      result = issue.submit(envelope(1, frag1))
      expect(result.status).to eq(:duplicate)
      expect(File.mtime(path)).to eq(mtime)
      expect(Dir.glob(File.join(work_dir, 'stage-*')).size).to eq(1)
    end

    it 'stages an out-of-order later fragment as waiting and never publishes early' do
      issue = open_issue
      result = issue.submit(envelope(3, frag3))
      expect(result.status).to eq(:waiting)
      expect(issue.waiting_segments).to eq([3])
      expect(File.exist?(target_path)).to be(false)
    end

    it 'raises ContentConflict on same number with different content and keeps the accepted copy' do
      issue = open_issue
      issue.submit(envelope(2, frag2))
      changed = [{ 'record_id' => 'b1', 'name' => 'Bo-CHANGED', 'note' => "x\ny", 'risk_score' => 2 }]
      expect { issue.submit(envelope(2, changed)) }
        .to raise_error(SmarterCSV::Segmented::ContentConflict)
      expect(issue.conflicts.size).to eq(1)
      expect(issue.conflicts.first['segment']).to eq(2)
      # original fragment remains authoritative
      expect(issue.submit(envelope(2, frag2)).status).to eq(:duplicate)
    end

    it 'rejects malformed envelopes' do
      issue = open_issue
      expect { issue.submit(envelope(9, frag1)) }.to raise_error(SmarterCSV::Segmented::MalformedFragment)
      expect { issue.submit(envelope(1, 'not-an-array')) }.to raise_error(SmarterCSV::Segmented::MalformedFragment)
      expect { issue.submit(envelope(1, frag1, issue_id: 'OTHER')) }.to raise_error(SmarterCSV::Segmented::MalformedFragment)
      bad = envelope(1, frag1).merge(checksum: 'deadbeef')
      expect { issue.submit(bad) }.to raise_error(SmarterCSV::Segmented::MalformedFragment)
    end
  end

  describe 'publication' do
    it 'publishes exactly one atomically-named product once all fragments are confirmed' do
      issue = open_issue
      issue.submit(envelope(3, frag3))
      issue.submit(envelope(1, frag1))
      expect(File.exist?(target_path)).to be(false)
      issue.submit(envelope(2, frag2))
      expect(issue.status).to eq(:published)
      expect(File.exist?(target_path)).to be(true)
      expect(Dir.glob(File.join(work_dir, '**', '*.tmp-*'))).to be_empty
    end

    it 'strips internal fields and preserves multiline values and segment order' do
      issue = open_issue
      issue.submit(envelope(3, frag3))
      issue.submit(envelope(1, frag1))
      issue.submit(envelope(2, frag2))

      rows = SmarterCSV.parse(File.read(target_path))
      expect(rows.map { |r| r[:record_id] }).to eq(%w[a1 b1 c1b])
      expect(rows.first.keys).to contain_exactly(:record_id, :name, :note)
      expect(rows.find { |r| r[:record_id] == 'b1' }[:note]).to eq("x\ny")
      expect(File.read(target_path)).not_to include('internal_case_id', 'risk_score')
    end

    it 'never republishes on replay and keeps a stable checksum' do
      issue = open_issue
      [frag1, frag2, frag3].each_with_index { |f, i| issue.submit(envelope(i + 1, f)) }
      checksum = Digest::SHA256.file(target_path).hexdigest
      issue.submit(envelope(1, frag1))
      issue.submit(envelope(2, frag2))
      expect(Digest::SHA256.file(target_path).hexdigest).to eq(checksum)
    end
  end

  describe 'crash recovery' do
    it 'ignores partial output temp files and derives the gap from confirmed inputs' do
      issue = open_issue
      issue.submit(envelope(1, frag1))
      FileUtils.mkdir_p(File.dirname(target_path)); File.write("#{target_path}.tmp-crash", "record_id,name,note\npartial\n")

      reopened = described_class.reopen(work_dir)
      expect(File.exist?("#{target_path}.tmp-crash")).to be(false)
      expect(reopened.missing_segments).to eq([2, 3])
      expect(reopened.published?).to be(false)
    end

    it 'treats a corrupt/missing staged payload as unconsumed even if the journal lists it' do
      issue = open_issue
      issue.submit(envelope(1, frag1))
      File.write(File.join(work_dir, 'stage-seg-0001.jsonl'), '{broken json')

      reopened = described_class.reopen(work_dir)
      expect(reopened.missing_segments).to eq([1, 2, 3])
    end

    it 'recovers to a single product after the missing fragment is supplied' do
      issue = open_issue
      issue.submit(envelope(3, frag3))
      FileUtils.mkdir_p(File.dirname(target_path)); File.write("#{target_path}.tmp-crash", 'partial')
      reopened = described_class.reopen(work_dir)
      reopened.submit(envelope(1, frag1))
      reopened.submit(envelope(2, frag2))
      expect(reopened.published?).to be(true)
      expect(described_class.reopen(work_dir).status).to eq(:published)
    end

    it 'detects a deleted published product on reopen and republishes from inputs' do
      issue = open_issue
      [frag1, frag2, frag3].each_with_index { |f, i| issue.submit(envelope(i + 1, f)) }
      File.unlink(target_path)
      reopened = described_class.reopen(work_dir)
      expect(reopened.published?).to be(false)
      expect(reopened.missing_segments).to be_empty
      expect(reopened.publish!).to be(true)
      expect(File.exist?(target_path)).to be(true)
    end
  end

  describe '#write_receipts' do
    it 'emits one row per confirmed segment via SmarterCSV' do
      issue = open_issue
      issue.submit(envelope(1, frag1))
      issue.submit(envelope(3, frag3))
      issue.write_receipts(receipt_path)
      rows = SmarterCSV.parse(File.read(receipt_path))
      expect(rows.map { |r| r[:segment] }).to eq([1, 3])
      expect(rows.map { |r| r[:status] }).to eq(%w[accepted pending])
    end
  end
end
