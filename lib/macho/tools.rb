# frozen_string_literal: true

module MachO
  # A collection of convenient methods for common operations on Mach-O and Fat
  # binaries.
  module Tools
    # @param filename [String] the Mach-O or Fat binary being read
    # @return [Array<String>] an array of all dylibs linked to the binary
    def self.dylibs(filename)
      file = MachO.open(filename)

      file.linked_dylibs
    end

    # Changes the dylib ID of a Mach-O or Fat binary, overwriting the source
    #  file.
    # @param filename [String] the Mach-O or Fat binary being modified
    # @param new_id [String] the new dylib ID for the binary
    # @param options [Hash]
    # @option options [Boolean] :strict (true) whether or not to fail loudly
    #  with an exception if the change cannot be performed
    # @return [void]
    def self.change_dylib_id(filename, new_id, options = {})
      file = MachO.open(filename)

      file.change_dylib_id(new_id, options)
      file.write!
    end

    # Changes a shared library install name in a Mach-O or Fat binary,
    #  overwriting the source file.
    # @param filename [String] the Mach-O or Fat binary being modified
    # @param old_name [String] the old shared library name
    # @param new_name [String] the new shared library name
    # @param options [Hash]
    # @option options [Boolean] :strict (true) whether or not to fail loudly
    #  with an exception if the change cannot be performed
    # @return [void]
    def self.change_install_name(filename, old_name, new_name, options = {})
      file = MachO.open(filename)

      file.change_install_name(old_name, new_name, options)
      file.write!
    end

    # Controlled migration of a shared library install name in a Mach-O or Fat
    # binary, with an explicit multi-slice success boundary.
    #
    # The change is staged in a temporary file next to the destination and
    # applied only to the approved architecture scope. The result is published
    # with an atomic rename only when every in-scope slice succeeds; otherwise
    # the source artifact is left byte-for-byte untouched and the returned
    # {MachO::ControlledModification::Result} carries the failed candidates.
    # @param filename [String] the Mach-O or Fat binary being modified
    # @param old_name [String] the old shared library name
    # @param new_name [String] the new shared library name
    # @param options [Hash]
    # @option options [Symbol, Array<Symbol>] :archs (:all) the architecture
    #   classes approved for modification: `:all`, a CPU type symbol
    #   (`:i386`, `:x86_64`, `:ppc`, `:arm64`, ...), or an array of symbols
    # @option options [String] :destination (nil) publish to this path instead
    #   of atomically replacing `filename`
    # @return [MachO::ControlledModification::Result]
    # @see MachO::ControlledModification.migrate_install_name
    def self.controlled_change_install_name(filename, old_name, new_name, options = {})
      ControlledModification.migrate_install_name(filename, old_name, new_name, options)
    end

    # Run a caller-supplied modification block over the approved architecture
    # scope with the same staging and atomic-publish boundary as
    # {.controlled_change_install_name}.
    # @param filename [String] the Mach-O or Fat binary being modified
    # @param options [Hash] see {MachO::ControlledModification.run}
    # @yield [MachOFile] each in-scope slice to modify
    # @return [MachO::ControlledModification::Result]
    def self.controlled_modify(filename, options = {}, &block)
      ControlledModification.run(filename, options, &block)
    end

    # Changes a runtime path in a Mach-O or Fat binary, overwriting the source
    #  file.
    # @param filename [String] the Mach-O or Fat binary being modified
    # @param old_path [String] the old runtime path
    # @param new_path [String] the new runtime path
    # @param options [Hash]
    # @option options [Boolean] :strict (true) whether or not to fail loudly
    #  with an exception if the change cannot be performed
    # @option options [Boolean] :uniq (false) whether or not to change duplicate
    #  rpaths simultaneously
    # @return [void]
    def self.change_rpath(filename, old_path, new_path, options = {})
      file = MachO.open(filename)

      file.change_rpath(old_path, new_path, options)
      file.write!
    end

    # Add a runtime path to a Mach-O or Fat binary, overwriting the source file.
    # @param filename [String] the Mach-O or Fat binary being modified
    # @param new_path [String] the new runtime path
    # @param options [Hash]
    # @option options [Boolean] :strict (true) whether or not to fail loudly
    #  with an exception if the change cannot be performed
    # @return [void]
    def self.add_rpath(filename, new_path, options = {})
      file = MachO.open(filename)

      file.add_rpath(new_path, options)
      file.write!
    end

    # Delete a runtime path from a Mach-O or Fat binary, overwriting the source
    #  file.
    # @param filename [String] the Mach-O or Fat binary being modified
    # @param old_path [String] the old runtime path
    # @param options [Hash]
    # @option options [Boolean] :strict (true) whether or not to fail loudly
    #  with an exception if the change cannot be performed
    # @option options [Boolean] :uniq (false) whether or not to delete duplicate
    #  rpaths simultaneously
    # @return [void]
    def self.delete_rpath(filename, old_path, options = {})
      file = MachO.open(filename)

      file.delete_rpath(old_path, options)
      file.write!
    end

    # Merge multiple Mach-Os into one universal (Fat) binary.
    # @param filename [String] the fat binary to create
    # @param files [Array<String>] the files to merge
    # @param fat64 [Boolean] whether to use {Headers::FatArch64}s to represent each slice
    # @return [void]
    def self.merge_machos(filename, *files, fat64: false)
      machos = files.map do |file|
        macho = MachO.open(file)
        case macho
        when MachO::MachOFile
          macho
        else
          macho.machos
        end
      end.flatten

      fat_macho = MachO::FatFile.new_from_machos(*machos, :fat64 => fat64)
      fat_macho.write(filename)
    end
  end
end
