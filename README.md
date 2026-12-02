ruby-macho
================

[![Gem Version](https://badge.fury.io/rb/ruby-macho.svg)](https://badge.fury.io/rb/ruby-macho)
[![CI](https://github.com/Homebrew/ruby-macho/actions/workflows/tests.yml/badge.svg)](https://github.com/Homebrew/ruby-macho/actions/workflows/tests.yml)
[![Coverage Status](https://codecov.io/gh/Homebrew/ruby-macho/branch/main/graph/badge.svg)](https://codecov.io/gh/Homebrew/ruby-macho)

A Ruby library for examining and modifying Mach-O files.

### What is a Mach-O file?

The [Mach-O file format](https://en.wikipedia.org/wiki/Mach-O) is used by macOS
and iOS (among others) as a general purpose binary format for object files,
executables, dynamic libraries, and so forth.

### Installation

ruby-macho can be installed via RubyGems:

```bash
$ gem install ruby-macho
```

### Documentation

Full documentation is available on [RubyDoc](https://www.rubydoc.info/gems/ruby-macho/).

A quick example of what ruby-macho can do:

```ruby
require 'macho'

file = MachO::MachOFile.new("/path/to/my/binary")

# get the file's type (object, dynamic lib, executable, etc)
file.filetype # => :execute

# get all load commands in the file and print their offsets:
file.load_commands.each do |lc|
  puts "#{lc.type}: offset #{lc.offset}, size: #{lc.cmdsize}"
end

# access a specific load command
lc_vers = file[:LC_VERSION_MIN_MACOSX].first
puts lc_vers.version_string # => "10.10.0"
```

### Ad-hoc code signing

Changing a Mach-O load command invalidates any existing code signature. This is
especially important when Homebrew pours bottles on Apple Silicon, where native
code must remain signed after its paths are rewritten. `MachO.codesign!` creates
the required ad-hoc signature in Ruby instead of invoking `/usr/bin/codesign`:

```ruby
MachO.codesign!("/path/to/my/binary")
```

### Controlled multi-slice migration

Rewriting an install name in a universal (fat) binary is a multi-slice
operation: one architecture may carry the approved library name while another
does not, and a longer replacement can exhaust a slice's header padding. The
ordinary `MachO::Tools.change_install_name` path applies changes in place and
raises on the first failure. For migrations that need an explicit success
boundary, use the opt-in controlled entry point:

```ruby
require "macho"

result = MachO::ControlledModification.migrate_install_name(
  "/path/to/Universal.dylib",
  "old/location/libFoo.dylib",
  "@rpath/approved/libFoo.dylib",
  :archs => :all # or :x86_64, :ppc, [:i386, :x86_64], ...
)

if result.committed?
  puts "landed slices: #{result.landed_archs.inspect}"
else
  # Nothing was published: the destination is still the original artifact.
  result.failed_candidates.each do |candidate|
    puts "slice #{candidate.index} (#{candidate.cputype}) failed: " \
         "#{candidate.error_class}: #{candidate.error.message}"
  end

  # Review the candidates, then approve only the feasible architecture class.
  MachO::ControlledModification.migrate_install_name(
    "/path/to/Universal.dylib", old_name, new_name, :archs => :x86_64
  )
end
```

The change is staged in a temporary file next to the destination and published
with an atomic rename only when every in-scope slice succeeds; failed slices
are collected as `MachO::ControlledModification::SliceOutcome` candidates
instead of aborting the pass. `MachO::Tools.controlled_change_install_name`
and `MachO.controlled_change_install_name` are file-level wrappers with the
same contract, and `MachO::ControlledModification.run` accepts a block for other
slice modifications. `ruby verify_controlled_migration.rb` exercises success,
single-architecture approval, and mid-way failure on the repository's two
fat slice pairs under `$TMPDIR` and writes a Markdown report.


### What works?

* Reading data from x86/x86_64/arm64/PPC Mach-O files (other architectures are unsupported, but may work)
* Changing the IDs of Mach-O and Fat dylibs
* Changing install names in Mach-O and Fat files
* Controlled, scope-limited multi-slice migrations with staging, atomic
  commit, and per-slice failure reports (`MachO::ControlledModification`)
* Adding, deleting, and modifying rpaths.
* Parsing embedded code signatures and applying ad-hoc signatures in pure Ruby.

### Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for repository setup, checks, fixture
guidance, and the contribution process.

### Attribution

* Constants were taken from Apple, Inc's
[`loader.h` in `cctools/include/mach-o`](https://opensource.apple.com/source/cctools/cctools-973.0.1/include/mach-o/loader.h.auto.html).
(Apple Public Source License 2.0).
* Code-signing constants and structures follow Apple, Inc's
[`cs_blobs.h` in XNU](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h).
* Binary files used for testing were taken from The LLVM Project. ([Apache License v2.0 with LLVM Exceptions](test/bin/llvm/LICENSE.txt)).

### License

`ruby-macho` is licensed under the MIT License.

For the exact terms, see the [license](LICENSE) file.
