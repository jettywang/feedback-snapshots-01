# frozen_string_literal: true

require 'logger'
require 'tmpdir'
require 'fileutils'

RSpec.describe 'Listen root-scoped subscriptions', acceptance: true do
  # Two independent services, each owning a directory that contains a file
  # with the very same name (settings.yml). The listener watches both roots
  # at once, but the services must not receive each other's events.
  let(:service_a_dir) { Pathname.new(Dir.mktmpdir('listen-service-a-')) }
  let(:service_b_dir) { Pathname.new(Dir.mktmpdir('listen-service-b-')) }
  let(:elsewhere) { Pathname.new(Dir.mktmpdir('listen-elsewhere-')) }

  let(:root_a) { service_a_dir.realpath }
  let(:root_b) { service_b_dir.realpath }

  let(:restricted_a) { [] }
  let(:restricted_b) { [] }
  let(:legacy) { [] }

  let(:listener) do
    Listen.to(
      root_a.to_s,
      root_b.to_s,
      force_polling: true,
      latency: 0.1,
      wait_for_delay: 0.05
    ) do |modified, added, removed|
      legacy << { modified: modified.dup, added: added.dup, removed: removed.dup }
    end
  end

  # The first example deliberately changes the process working directory;
  # make sure it is always restored so other examples keep a valid cwd.
  around do |example|
    original_pwd = Dir.pwd
    example.run
  ensure
    Dir.chdir(original_pwd)
  end

  before do
    File.write(service_a_dir.join('settings.yml'), "a: 1\n")
    File.write(service_b_dir.join('settings.yml'), "b: 1\n")

    listener.subscribe(root_a) do |modified, added, removed|
      restricted_a << { modified: modified.dup, added: added.dup, removed: removed.dup }
    end
    listener.subscribe(root_b) do |modified, added, removed|
      restricted_b << { modified: modified.dup, added: added.dup, removed: removed.dup }
    end

    listener.start
    sleep 1.0 # let the adapter build its records
  end

  after do
    listener.stop
    FileUtils.rm_rf([service_a_dir, service_b_dir, elsewhere])
  end

  def wait_for_polling_cycles(cycles = 4)
    sleep(0.15 * cycles)
  end

  def collect_until(container)
    deadline = Time.now + 5
    sleep 0.1 while container.empty? && Time.now < deadline
  end

  it 'keeps root identity through batching, chdir and merging' do
    # Pause processing so both adapters' events pile up into the same queue
    # batch instead of being handled in separate callback rounds.
    listener.pause

    # Service A replaces the file the way editors/atomic writers do.
    temp = service_a_dir.join('settings.yml.tmp')
    File.write(temp, "a: 2\n")
    File.rename(temp, service_a_dir.join('settings.yml'))

    # Service B performs a plain in-place update of the same-named file.
    File.write(service_b_dir.join('settings.yml'), "b: 2\n")

    wait_for_polling_cycles

    # Change the process working directory *after* the events were queued.
    # Relative display paths must already be frozen, and root authorization
    # must still work because it relies on canonical roots, not on the cwd.
    Dir.chdir(elsewhere)

    listener.start # resume
    collect_until(restricted_a)
    collect_until(restricted_b)
    sleep 0.3

    modified_a = restricted_a.flat_map { |batch| batch[:modified] }
    modified_b = restricted_b.flat_map { |batch| batch[:modified] }

    # Each restricted callback only sees its own approved root's event, even
    # though both files share the name settings.yml.
    expect(modified_a).to contain_exactly(root_a.join('settings.yml').to_s)
    expect(modified_b).to contain_exactly(root_b.join('settings.yml').to_s)

    # Nothing ever leaks across roots.
    expect(modified_a).not_to include(root_b.join('settings.yml').to_s)
    expect(modified_b).not_to include(root_a.join('settings.yml').to_s)

    # The shared legacy callback still gets both events.
    legacy_modified = legacy.flat_map { |batch| batch[:modified] }
    expect(legacy_modified).to contain_exactly(
      root_a.join('settings.yml').to_s,
      root_b.join('settings.yml').to_s
    )
  end

  context 'when an event cannot be tied to an approved root' do
    let(:log_buffer) { StringIO.new }
    let(:original_logger) { Listen.logger }

    before do
      Listen.logger = Logger.new(log_buffer)
    end

    after do
      Listen.logger = original_logger
    end

    it 'keeps it out of both restricted callbacks but keeps the legacy one' do
      # Inject a queued event whose root identity is unknown (nil), as could
      # happen from an internal source that cannot prove where it came from.
      queue = listener.instance_variable_get(:@backend).
        instance_variable_get(:@adapter).config.queue
      queue << [:file, :modified, root_a, 'settings.yml', nil, nil]

      collect_until(legacy)
      sleep 0.3

      expect(restricted_a).to be_empty
      expect(restricted_b).to be_empty

      legacy_modified = legacy.flat_map { |batch| batch[:modified] }
      expect(legacy_modified).to include(root_a.join('settings.yml').to_s)

      expect(log_buffer.string).to include('unconfirmable root')
      expect(log_buffer.string).to include('settings.yml')
    end
  end
end

RSpec.describe 'Listen root-scoped subscriptions with relative display', acceptance: true do
  let(:service_dir) { Pathname.new(Dir.mktmpdir('listen-relative-')) }
  let(:root) { service_dir.realpath }
  let(:legacy) { [] }
  let(:restricted) { [] }

  around do |example|
    original_pwd = Dir.pwd
    example.run
  ensure
    Dir.chdir(original_pwd)
  end

  it 'keeps the legacy relative-path display while authorizing by real root' do
    Dir.chdir(service_dir)

    File.write(service_dir.join('settings.yml'), "v: 1\n")

    listener = Listen.to(root.to_s, relative: true, force_polling: true, latency: 0.05) do |modified, added, removed|
      legacy << [modified, added, removed]
    end
    listener.subscribe(root) { |modified, added, removed| restricted << [modified, added, removed] }
    listener.start
    sleep 1.0

    File.write(service_dir.join('settings.yml'), "v: 2\n")

    deadline = Time.now + 5
    sleep 0.1 while legacy.empty? && Time.now < deadline
    sleep 0.3
    listener.stop

    legacy_modified = legacy.flat_map(&:first)
    restricted_modified = restricted.flat_map(&:first)

    # Existing :relative convention is preserved for the shared callback.
    expect(legacy_modified).to include('settings.yml')
    expect(legacy_modified).not_to include(root.join('settings.yml').to_s)

    # The root-scoped callback still works because authorization uses the
    # canonical root, not the displayed relative path.
    expect(restricted_modified).to include('settings.yml')
  ensure
    FileUtils.rm_rf(service_dir)
  end
end
