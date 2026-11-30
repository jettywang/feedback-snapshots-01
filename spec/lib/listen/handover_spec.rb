# frozen_string_literal: true

RSpec.describe Listen::Handover do
  let(:silencer) { Listen::Silencer.new(ignore!: []) }
  let(:root) { Dir.mktmpdir('listen-handover-unit') }

  after { FileUtils.rm_rf(root) }

  def tree(name, files)
    path = File.join(root, name)
    FileUtils.mkdir_p(path)
    files.each { |file, contents| File.write(File.join(path, file), contents) }
    path
  end

  describe '#prepare' do
    it 'scans the new root without touching the old root' do
      old_root = tree('old', 'old.conf' => 'old')
      new_root = tree('new', 'new.conf' => 'new')

      subject = described_class.new(silencer)
      snapshot = subject.prepare(old_root, 0, new_root)

      expect(snapshot.state).to eq(:ready)
      expect(snapshot.root).to eq(new_root)
      expect(snapshot.previous_root).to eq(old_root)
      expect(snapshot.previous_generation).to eq(0)
      expect(snapshot.generation).to be_nil
      expect(snapshot.tree.keys).to eq(['new.conf'])
      expect(snapshot).to be_complete
      expect(subject.state).to eq(:ready)
    end

    it 'returns detached trees so later scans cannot mutate a staged snapshot' do
      old_root = tree('old', 'old.conf' => 'old')
      new_root = tree('new', 'new.conf' => 'new')

      subject = described_class.new(silencer)
      snapshot = subject.prepare(old_root, 0, new_root)
      snapshot.tree['new.conf'][:size] = 999

      expect(subject.snapshot.tree['new.conf'][:size]).not_to eq(999)
    end

    it 'marks an unreadable new root as failed' do
      old_root = tree('old', 'old.conf' => 'old')
      missing = File.join(root, 'missing')

      subject = described_class.new(silencer)
      expect do
        subject.prepare(old_root, 0, missing)
      end.to raise_error(Listen::Error::IncompleteBaseline, /full scan/)

      snapshot = subject.snapshot
      expect(snapshot.state).to eq(:failed)
      expect(snapshot).not_to be_ready
      expect(snapshot).not_to be_complete
      expect(snapshot.error).to be_a(Errno::ENOENT)
      expect(subject).not_to be_pending
    end

    it 'allows a retry after a failed scan' do
      old_root = tree('old', 'old.conf' => 'old')
      new_root = tree('new', 'new.conf' => 'new')

      subject = described_class.new(silencer)
      expect { subject.prepare(old_root, 0, File.join(root, 'missing')) }.
        to raise_error(Listen::Error::IncompleteBaseline)

      retried = subject.prepare(old_root, 0, new_root)
      expect(retried.state).to eq(:ready)
      expect(retried.error).to be_nil
    end

    it 'refuses a second prepare while one is waiting for approval' do
      old_root = tree('old', 'old.conf' => 'old')
      new_root = tree('new', 'new.conf' => 'new')

      subject = described_class.new(silencer)
      subject.prepare(old_root, 0, new_root)

      expect { subject.prepare(old_root, 0, new_root) }.
        to raise_error(Listen::Error::HandoverPending)
    end
  end

  describe '#publish' do
    it 'binds the new generation to the staged root only after approval' do
      old_root = tree('old', 'old.conf' => 'old')
      new_root = tree('new', 'new.conf' => 'new')

      subject = described_class.new(silencer)
      subject.prepare(old_root, 0, new_root)
      expect(subject.effective?).to be(false)

      published = subject.publish(1)

      expect(published.state).to eq(:published)
      expect(published.generation).to eq(1)
      expect(subject.generation).to eq(1)
      expect(subject.published_root).to eq(new_root)
      expect(subject).to be_effective
    end

    it 'refuses to publish when no scan was prepared' do
      subject = described_class.new(silencer)

      expect { subject.publish(1) }.
        to raise_error(Listen::Error::HandoverState, /no prepared handover/)
    end

    it 'refuses to publish a failed scan' do
      old_root = tree('old', 'old.conf' => 'old')
      subject = described_class.new(silencer)
      expect { subject.prepare(old_root, 0, File.join(root, 'missing')) }.
        to raise_error(Listen::Error::IncompleteBaseline)

      expect { subject.publish(1) }.
        to raise_error(Listen::Error::IncompleteBaseline, /not ready/)
    end

    it 'refuses to publish twice' do
      old_root = tree('old', 'old.conf' => 'old')
      new_root = tree('new', 'new.conf' => 'new')
      subject = described_class.new(silencer)
      subject.prepare(old_root, 0, new_root)
      subject.publish(1)

      expect { subject.publish(2) }.
        to raise_error(Listen::Error::HandoverState, /already published/)
    end
  end

  describe '#abandon' do
    it 'discards a staged scan without changing ownership' do
      old_root = tree('old', 'old.conf' => 'old')
      new_root = tree('new', 'new.conf' => 'new')
      subject = described_class.new(silencer)
      subject.prepare(old_root, 0, new_root)

      abandoned = subject.abandon

      expect(abandoned.state).to eq(:abandoned)
      expect(subject.generation).to eq(0)
      expect(subject).not_to be_effective
    end

    it 'refuses to abandon after publish' do
      old_root = tree('old', 'old.conf' => 'old')
      new_root = tree('new', 'new.conf' => 'new')
      subject = described_class.new(silencer)
      subject.prepare(old_root, 0, new_root)
      subject.publish(1)

      expect { subject.abandon }.
        to raise_error(Listen::Error::HandoverState, /published/)
    end
  end
end
