import os
from pathlib import Path
import re
import subprocess
import typing
import unittest

import gtirb
import gtirb_test_helpers as gth
import dummyso
import hello_world

from pprinter_helpers import (
    BinaryPPrinterTest,
    run_asm_pprinter,
    run_asm_pprinter_with_version_script,
)


@unittest.skipUnless(os.name == "posix", "only runs on Linux")
class ElfBinaryPrinterTests(BinaryPPrinterTest):
    def readelf(self, path: Path, *args) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["readelf", path, *args],
            check=True,
            capture_output=True,
            text=True,
        )

    def assert_readelf_syms(
        self,
        readelf: typing.Union[str, Path],
        *syms: typing.List[typing.Tuple[str, str, str, str]],
    ) -> typing.List[int]:
        """
        Assert that a symbol is present in the given readelf output, and return
        its address

        The first argument can either be a Path (in which readelf --dyn-syms is
        run on it) or an existing readelf output string.
        """
        if isinstance(readelf, Path):
            readelf = self.readelf(readelf, "--dyn-syms").stdout

        pattern = r"([0-9a-f]+)\s+\d+\s+{}\s+{}\s+{}\s+(UND|\d+)\s+{}\s+"
        return [
            self.assertRegexMatch(readelf, pattern.format(*s)).group(1)
            for s in syms
        ]

    def assert_libs_in_ldd(self, exe_path: Path, libs: typing.List[str]):
        """
        Asserts each lib in `libs` is linked by the ELF at `exe_path`
        """
        ldd = subprocess.run(
            ["ldd", exe_path], check=True, capture_output=True, text=True
        )
        for lib in libs:
            self.assertIn(lib, ldd.stdout)

    def build_basic_ir(
        self,
    ) -> typing.Tuple[gtirb.IR, gtirb.Module, gtirb.ByteInterval]:
        """
        Build a generic IR with a _start procedure.

        :returns (ir, module, text-byte-interval)
        """
        ir, module = gth.create_test_module(
            gtirb.Module.FileFormat.ELF,
            gtirb.Module.ISA.X64,
        )
        text_section, text_bi = gth.add_text_section(module, address=0x10000)

        # For the following code:
        #    48 31 c0                xor    %rax,%rax
        #    48 c7 c0 3c 00 00 00    mov    $0x3c,%rax
        #    48 31 ff                xor    %rdi,%rdi
        #    0f 05                   syscall
        cb = gth.add_code_block(
            text_bi,
            b"\x48\x31\xc0"
            b"\x48\xc7\xc0\x3c\x00\x00\x00"
            b"\x48\x31\xff"
            b"\x0f\x05",
        )
        symbol_start = gth.add_symbol(module, "_start", cb)
        module.aux_data["elfSymbolInfo"].data[symbol_start.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )
        return ir, module, text_bi

    def test_dummyso(self):
        """
        Test printing a simple GTIRB with --dummy-so.
        """
        ir = dummyso.build_gtirb()
        with self.binary_print(
            ir, "--dummy-so", "yes", "--skip-section=.interp"
        ) as result:
            # Make sure the .so libs have been built
            libdir = Path(__file__).parent / "dummyso_libs"
            self.assertTrue(libdir.exists())
            subprocess.run("make", cwd=libdir, check=True)
            self.assertTrue((libdir / "libmya.so").exists())
            self.assertTrue((libdir / "libmyb.so").exists())

            # Run the resulting binary with the directory containing the actual
            # .so libs in LD_LIBRARY_PATH, so the loader can find them.
            exec_proc = subprocess.run(
                str(result.path),
                env={"LD_LIBRARY_PATH": libdir},
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertTrue("a() invoked!" in exec_proc.stdout)
            self.assertTrue("b() invoked!" in exec_proc.stdout)

    def test_dummyso_plt_sec(self):
        """
        Test printing a GTIRB where a symbol is attached to a PLT entry in
        .plt.sec.

        Verify that the symbol is generated in dummyso.
        """
        ir = dummyso.build_plt_sec_gtirb()
        with self.binary_print(
            ir, "--dummy-so", "yes", "--skip-section=.interp"
        ) as result:
            # Make sure the .so libs have been built
            libdir = Path(__file__).parent / "dummyso_libs"
            self.assertTrue(libdir.exists())
            subprocess.run("make", cwd=libdir, check=True)
            self.assertTrue((libdir / "libmya.so").exists())
            self.assertTrue((libdir / "libmyb.so").exists())

            # Run the resulting binary with the directory containing the actual
            # .so libs in LD_LIBRARY_PATH, so the loader can find them.
            exec_proc = subprocess.run(
                str(result.path),
                env={"LD_LIBRARY_PATH": libdir},
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertTrue("a() invoked!" in exec_proc.stdout)
            self.assertTrue("b() invoked!" in exec_proc.stdout)

            # Ensure the bindings of a and b are GLOBAL and WEAK, respectively.
            self.assert_readelf_syms(
                result.path,
                ("FUNC", "GLOBAL", "DEFAULT", "a"),
                ("FUNC", "WEAK", "DEFAULT", "b"),
            )

    def test_dummyso_copy_relocated(self):
        """
        Test printing a GTIRB with --dummy-so where its only external symbols
        are members of a single COPY-relocated group.

        Verify that the final binary's symbols are generated correctly.
        """
        ir = dummyso.build_copy_relocated_gtirb()
        with self.binary_print(ir, "--dummy-so", "yes") as result:
            self.assert_libs_in_ldd(result.path, "libvalue.so")

            # Ensure the GLOBAL and WEAK versions of the COPY-relocated symbol
            # refer to the same address; this verifies that they were grouped
            # together for printing.
            sym_addr, sym_addr_weak = self.assert_readelf_syms(
                result.path,
                ("OBJECT", "GLOBAL", "DEFAULT", "__lib_value"),
                ("OBJECT", "WEAK", "DEFAULT", "__lib_value_weak"),
            )
            # Both symbols should be at the same address.
            self.assertEqual(sym_addr, sym_addr_weak)

    def test_dummyso_tls(self):
        """
        Test printing a GTIRB that links a TLS symbol with --dummy-so
        """
        ir = dummyso.build_tls_gtirb()
        with self.binary_print(ir, "--dummy-so", "yes") as result:
            self.assert_libs_in_ldd(result.path, "libvalue.so")

            # Ensure the TLS symbol is linked
            self.assert_readelf_syms(
                result.path,
                ("TLS", "GLOBAL", "DEFAULT", "__lib_value@LIBVALUE_1.0"),
            )

    def test_dummyso_versioned_syms(self):
        """
        Test printing a GTIRB with --dummy-so where there are multiple external
        versioned symbols of the same name
        """
        ir = dummyso.build_versioned_syms_gtirb()
        with self.binary_print(ir, "--dummy-so", "yes") as result:
            self.assert_libs_in_ldd(result.path, "libmya.so")

            # Ensure the symbols are present
            self.assert_readelf_syms(
                result.path,
                ("FUNC", "GLOBAL", "DEFAULT", "a@LIBA_1.0"),
                ("FUNC", "GLOBAL", "DEFAULT", "a@LIBA_2.0"),
            )

    def test_dummyso_weak_versioned_sym_shared(self):
        """
        Test printing a GTIRB with --dummy-so where there are multiple external
        versioned symbols of the same name

        Fails if gtirb-pprinter does not apply --no-as-needed
        """
        ir = dummyso.build_weak_versioned_sym_gtirb()
        with self.binary_print(ir, "--dummy-so", "yes", "--shared") as result:
            self.assert_libs_in_ldd(result.path, "libmya.so")

            # Ensure the symbols are present
            self.assert_readelf_syms(
                result.path,
                ("FUNC", "WEAK", "DEFAULT", "a@LIBA_1.0"),
            )

    def test_dummyso_linker_defined_syms(self):
        """
        Test printing a GTIRB with --dummy-so where _DYNAMIC and __ehdr_start
        are left for the linker to define, as ddisasm does.
        """
        ir = dummyso.build_linker_defined_syms_gtirb()
        with self.binary_print(ir, "--dummy-so", "yes") as result:
            self.assert_libs_in_ldd(result.path, ["libmya.so"])

            # Both symbols must be the local definitions, not imports.
            symtab = self.readelf(result.path, "--syms").stdout
            self.assert_readelf_syms(
                symtab,
                ("OBJECT", "LOCAL", "DEFAULT", "_DYNAMIC"),
                ("NOTYPE", "LOCAL", "DEFAULT", "__ehdr_start"),
            )
            dynsyms = self.readelf(result.path, "--dyn-syms").stdout
            self.assertNotIn("_DYNAMIC", dynsyms)
            self.assertNotIn("__ehdr_start", dynsyms)

    def test_dummyso_no_libs(self):
        """
        Test printing a GTIRB that has no libraries with --dummy-so=yes
        """
        ir, _, _ = self.build_basic_ir()
        with self.binary_print(ir, "--dummy-so", "yes"):
            # Just verify binary_print succeeded.
            pass

    def test_dummyso_version_script(self):
        """
        Test printing version script
        """
        ir, module, text_bi = self.build_basic_ir()

        foo_block = gth.add_code_block(text_bi, b"\xC3")
        symbol_foo = gth.add_symbol(module, "foo", foo_block)
        module.aux_data["elfSymbolInfo"].data[symbol_foo.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )
        foo_no_ver_block = gth.add_code_block(text_bi, b"\xC3")
        symbol_foo_no_ver = gth.add_symbol(
            module, "foo_no_ver", foo_no_ver_block
        )
        module.aux_data["elfSymbolInfo"].data[symbol_foo_no_ver.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )
        bar_block = gth.add_code_block(text_bi, b"\xC3")
        symbol_bar = gth.add_symbol(module, "bar", bar_block)
        module.aux_data["elfSymbolInfo"].data[symbol_bar.uuid] = (
            0,
            "FUNC",
            "LOCAL",
            "DEFAULT",
            0,
        )
        proxy_baz = gth.add_proxy_block(module)
        symbol_baz = gth.add_symbol(module, "baz", proxy_baz)
        module.aux_data["elfSymbolInfo"].data[symbol_baz.uuid] = (
            0,
            "OBJECT",
            "GLOBAL",
            "DEFAULT",
            0,
        )
        module.aux_data["elfSymbolVersions"] = gtirb.AuxData(
            type_name=(
                "tuple<mapping<uint16_t,tuple<sequence<string>,uint16_t>>,"
                "mapping<string,mapping<uint16_t,string>>,"
                "mapping<UUID,tuple<uint16_t,bool>>>"
            ),
            data=(
                # ElfSymVerDefs
                {1: (["LIBA_1.0"], 0), 2: (["LIBA_2.0"], 0)},
                # ElfSymVerNeeded
                {
                    "libmya.so": {
                        3: "LIBA_1.0",
                        4: "LIBA_2.0",
                    }
                },
                # ElfSymbolVersionsEntries
                {
                    # foo: global
                    symbol_foo.uuid: (1, False),
                    # bar: local
                    symbol_bar.uuid: (2, False),
                    # baz: external
                    symbol_baz.uuid: (3, False),
                },
            ),
        )

        vs = run_asm_pprinter_with_version_script(ir)

        # Version LIBA_1 should not include the external symbol baz.
        # Disambiguated names are kept local.
        pattern1 = (
            r"LIBA_1.0\s+{\s+global:\s+foo;\s+local:\s+\*_disambig_\*;\s+};"
        )
        self.assertRegexMatch(vs, pattern1)
        self.assertTrue("baz" not in vs)

        # Version LIBA_2 should not print out the local symbol bar
        pattern2 = r"LIBA_2.0\s+{\s+};"
        self.assertRegexMatch(vs, pattern2)
        self.assertTrue("bar" not in vs)

        with self.binary_print(ir, "--dummy-so", "yes", "--shared") as result:
            readelf = self.readelf(result.path, "--syms", "--dynamic")

        # The unversioned symbol `foo_no_ver` should exist.
        self.assert_readelf_syms(
            readelf.stdout,
            ("FUNC", "GLOBAL", "DEFAULT", "foo_no_ver"),
        )

    def test_default_version_no_symver(self):
        """
        A default-version definition is versioned by the version script
        alone: no .symver, and .symtab keeps the plain name.
        """
        ir, module, bi = self.build_basic_ir()
        foo = gth.add_symbol(module, "foo", gth.add_code_block(bi, b"\xC3"))
        gth.add_elf_symbol_info(module, foo, 1, "FUNC")
        module.aux_data["elfSymbolVersions"] = gtirb.AuxData(
            type_name=(
                "tuple<mapping<uint16_t,tuple<sequence<string>,uint16_t>>,"
                "mapping<string,mapping<uint16_t,string>>,"
                "mapping<UUID,tuple<uint16_t,bool>>>"
            ),
            data=({1: (["VERS_1"], 0)}, {}, {foo.uuid: (1, False)}),
        )

        self.assertNotIn(".symver", run_asm_pprinter(ir))

        with self.binary_print(ir, "--shared") as result:
            syms = self.readelf(result.path, "--syms", "-W").stdout
        dynsym, symtab = syms.split("Symbol table '.symtab'", 1)
        self.assertIn("foo@@VERS_1", dynsym)
        self.assertRegex(symtab, r"\sfoo\n")

    def test_multiple_versions_keep_symver(self):
        """
        When a name has several versions, .symver must select the default
        one: the version script lists the name under every version.
        """
        ir, module, bi = self.build_basic_ir()
        # The default version comes first, so it keeps the plain name.
        new = gth.add_symbol(module, "foo", gth.add_code_block(bi, b"\xC3"))
        old = gth.add_symbol(module, "foo", gth.add_code_block(bi, b"\xC3"))
        gth.add_elf_symbol_info(module, old, 1, "FUNC")
        gth.add_elf_symbol_info(module, new, 1, "FUNC")
        module.aux_data["elfSymbolVersions"] = gtirb.AuxData(
            type_name=(
                "tuple<mapping<uint16_t,tuple<sequence<string>,uint16_t>>,"
                "mapping<string,mapping<uint16_t,string>>,"
                "mapping<UUID,tuple<uint16_t,bool>>>"
            ),
            data=(
                {1: (["VERS_1"], 0), 2: (["VERS_2"], 0)},
                {},
                {old.uuid: (1, True), new.uuid: (2, False)},
            ),
        )

        with self.binary_print(ir, "--shared") as result:
            dynsym = self.readelf(result.path, "--dyn-syms", "-W").stdout
        self.assertIn("foo@VERS_1", dynsym)
        self.assertIn("foo@@VERS_2", dynsym)
        # The disambiguated name used for foo@VERS_1 is not exported.
        self.assertNotIn("disambig", dynsym)

    def test_base_version(self):
        """
        Make sure that base version is not printed out
        """
        ir, module, bi = self.build_basic_ir()

        foo_block = gth.add_code_block(bi, b"\xC3")
        foo_uuid = gth.add_function(module, "foo", foo_block)

        # Get the foo function symbol
        symbol_foo = module.aux_data["functionNames"].data[foo_uuid]
        module.aux_data["elfSymbolInfo"].data[symbol_foo.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )
        # Create another symbol pointing to the same block
        symbol_foo2 = gth.add_symbol(module, "foo", foo_block)
        module.aux_data["elfSymbolInfo"].data[symbol_foo2.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )

        bar_block = gth.add_code_block(bi, b"\xC3")
        bar_uuid = gth.add_function(module, "bar", bar_block)

        # Get the bar function symbol
        symbol_bar = module.aux_data["functionNames"].data[bar_uuid]
        module.aux_data["elfSymbolInfo"].data[symbol_bar.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )

        module.aux_data["elfSymbolVersions"] = gtirb.AuxData(
            type_name=(
                "tuple<mapping<uint16_t,tuple<sequence<string>,uint16_t>>,"
                "mapping<string,mapping<uint16_t,string>>,"
                "mapping<UUID,tuple<uint16_t,bool>>>"
            ),
            data=(
                # ElfSymVerDefs
                {
                    1: (["LIBA_1.0"], 0),
                    # Flags=1: base version
                    2: (["libmya.so"], 1),
                },
                # ElfSymVerNeeded
                {"libmya.so": {1: "LIBA_1.0"}},
                # ElfSymbolVersionsEntries
                {
                    symbol_foo.uuid: (1, True),
                    # symbol_foo2 gets the base version: @: hidden=True
                    symbol_foo2.uuid: (2, True),
                    # symbol_bar gets the base version: @@: hidden=False
                    symbol_bar.uuid: (2, False),
                },
            ),
        )

        asm = run_asm_pprinter(ir)
        print(asm)

        self.assertRegexMatch(asm, r"foo@LIBA_1.0")
        # The base version should not be printed out.
        self.assertNotRegex(
            asm,
            r"\.symver\s*.*,foo@libmya.so",
            msg="The base version 'libmya.so' should not be printed out",
        )
        self.assertNotRegex(
            asm,
            r"\.symver\s*.*,bar@@libmya.so|\.symver\s*.*,bar@@@libmya.so",
            msg="The base version 'libmya.so' should not be printed out",
        )

        # Build binary
        with self.binary_print(ir, "--shared") as result:
            readelf = self.readelf(result.path, "--syms", "--dynamic")

        # The unversioned symbol `foo` should exist.
        self.assert_readelf_syms(
            readelf.stdout,
            ("FUNC", "GLOBAL", "DEFAULT", "foo"),
        )

        # The unversioned symbol `bar` should exist.
        self.assert_readelf_syms(
            readelf.stdout,
            ("FUNC", "GLOBAL", "DEFAULT", "bar"),
        )

    def test_use_gcc(self):
        """
        Test --use-gcc, both with a gcc in PATH and with a full path to gcc
        """
        ir = hello_world.build_gtirb()

        which = subprocess.run(
            ["which", "gcc"],
            check=True,
            capture_output=True,
            text=True,
        )
        gcc_full_path = which.stdout.strip()

        gccs = ("gcc", gcc_full_path)

        for gcc in gccs:
            with self.subTest(gcc=gcc):
                with self.binary_print(ir, "--use-gcc", gcc):
                    # Just verify binary_print succeeded.
                    pass

    def test_object(self):
        """
        Test the --object argument
        """
        ir = hello_world.build_gtirb()
        with self.binary_print(ir, "--object") as result:
            output = subprocess.run(
                ["file", result.path],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertTrue("relocatable" in output.stdout)

    def subtest_dyn_option(
        self,
        mode: str,
        shared_option: typing.Optional[str],
        pie: bool,
        shared: bool,
    ):
        """
        Test that shared/pie options are automatically set up right.
        """
        # Build a GTIRB module with DT_INIT/DT_FINI entries.
        (ir, module) = gth.create_test_module(
            gtirb.Module.FileFormat.ELF,
            gtirb.Module.ISA.X64,
        )

        # Build code blocks
        section_flags = {
            gtirb.Section.Flag.Readable,
            gtirb.Section.Flag.Executable,
            gtirb.Section.Flag.Loaded,
            gtirb.Section.Flag.Initialized,
        }

        #    48 31 ff                xor    %rdi,%rdi
        #    0f 05                   syscall
        code_bytes = b"\x48\x31\xff\x0f\x05"
        code_blocks = {}
        addr = 0x10000
        section_name = ".text"
        (section, section_bi) = gth.add_section(
            module, section_name, address=addr, flags=section_flags
        )
        code_blocks[section_name] = gth.add_code_block(
            section_bi, code_bytes, {}
        )

        if mode == "EXEC":
            module.aux_data["binaryType"].data.append("EXEC")
        elif mode == "SHARED":
            module.aux_data["binaryType"].data.append("DYN")
            module.aux_data["binaryType"].data.append("SHARED")
        elif mode == "PIE":
            module.aux_data["binaryType"].data.append("DYN")
            module.aux_data["binaryType"].data.append("PIE")

        # Build symbols
        symbol_main = gth.add_symbol(module, "foo", code_blocks[".text"])
        module.aux_data["elfSymbolInfo"].data[symbol_main.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )

        # Build binary
        extra_args = ["--shared"]
        if shared_option:
            extra_args.append(shared_option)

        with self.binary_print(ir, *extra_args) as result:
            output = result.completed_process.stdout

            if pie:
                self.assertIn(" -pie", output)
            else:
                self.assertNotIn(" -pie", output)

            if shared:
                self.assertIn("-shared", output)
            else:
                self.assertNotIn("-shared", output)

            self.assertTrue(result.path.exists())

    def test_dyn_option(self):
        """
        Set up subtests for shared/pie option
        """
        subtests = (
            ("EXEC", "yes", False, True),
            ("EXEC", "no", False, False),
            ("EXEC", "auto", False, False),
            ("SHARED", "yes", False, True),
            ("SHARED", "no", True, False),
            ("SHARED", "auto", False, True),
            ("SHARED", None, False, True),
            ("PIE", "yes", False, True),
            ("PIE", "no", True, False),
            ("PIE", "auto", True, False),
        )

        for subtest in subtests:
            with self.subTest(subtest=subtest):
                self.subtest_dyn_option(*subtest)

    def subtest_dynamic_entries(
        self, sym_init: typing.Optional[str], sym_fini: typing.Optional[str]
    ):
        """
        Test that DT_INIT and DT_FINI entries are recreated
        """
        # Build a GTIRB module with DT_INIT/DT_FINI entries.
        ir, module = gth.create_test_module(
            gtirb.Module.FileFormat.ELF,
            gtirb.Module.ISA.X64,
            ["DYN", "PIE"],
        )

        # Add a .dynamic section (which gtirb-pprinter uses for detecting
        # static vs. dynamic binaries)
        gth.add_section(module, ".dynamic")

        # Build code blocks
        section_flags = {
            gtirb.Section.Flag.Readable,
            gtirb.Section.Flag.Executable,
            gtirb.Section.Flag.Loaded,
            gtirb.Section.Flag.Initialized,
        }

        #    48 31 ff                xor    %rdi,%rdi
        #    0f 05                   syscall
        code_bytes = b"\x48\x31\xff\x0f\x05"
        code_blocks = {}
        addr = 0x10000
        for section_name in (".text", ".init", ".fini"):
            (section, section_bi) = gth.add_section(
                module, section_name, address=addr, flags=section_flags
            )
            code_blocks[section_name] = gth.add_code_block(
                section_bi, code_bytes, {}
            )

            addr += 0x10

        # Build symbols
        symbol_start = gth.add_symbol(module, "_start", code_blocks[".text"])
        module.aux_data["elfSymbolInfo"].data[symbol_start.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )

        for section_name, sym_name in (
            (".init", sym_init),
            (".fini", sym_fini),
        ):
            if sym_name is None:
                continue
            symbol = gth.add_symbol(
                module, sym_name, code_blocks[section_name]
            )
            module.aux_data["elfSymbolInfo"].data[symbol.uuid] = (
                0,
                "FUNC",
                "LOCAL",
                "DEFAULT",
                0,
            )

        module.aux_data["libraries"].data.extend(["libc.so"])

        # Add DT_INIT and DT_FINI entries
        module.aux_data["elfDynamicInit"] = gtirb.AuxData(
            type_name="UUID", data=code_blocks[".init"].uuid
        )
        module.aux_data["elfDynamicFini"] = gtirb.AuxData(
            type_name="UUID", data=code_blocks[".fini"].uuid
        )

        # Build binary
        with self.binary_print(ir) as result:
            readelf = self.readelf(result.path, "--syms", "--dynamic")

        # Verify readelf output
        for (sym, tag) in ((sym_init, "INIT"), (sym_fini, "FINI")):
            # Find the tag
            pattern = r"0x[0-9a-f]+\s+\(" + tag + r"\)\s+(0x[0-9a-f]+)"
            dt_match = self.assertRegexMatch(readelf.stdout, pattern)

            if sym_name:
                # Find the symbol
                sym_addr = self.assert_readelf_syms(
                    readelf.stdout, ("FUNC", "GLOBAL", "HIDDEN", sym)
                )[0]

                # The symbol and the DT entry should have the same address
                self.assertEqual(int(sym_addr, 16), int(dt_match.group(1), 16))

    def test_dynamic_entries(self):
        """
        Set up subtests for DT_INIT and DT_FINI entries
        """
        subtests = (
            # Default names, which don't require -Wl,-init= arguments to the
            # linker
            ("_init", "_fini"),
            # Non-default names
            ("_my_init", "_my_fini"),
            # No symbols
            (None, None),
        )

        for subtest in subtests:
            with self.subTest(subtest=subtest):
                self.subtest_dynamic_entries(*subtest)

    CUSTOM_INTERP = b"/opt/custom/lib/ld-custom.so.1\x00"

    EXECUTABLE_TYPES = {"PIE": ["DYN", "PIE"], "EXEC": ["EXEC"]}

    # An .interp section's bytes, or a mapping from offsets to the contents of
    # separate byte intervals. None is an empty section.
    InterpSection = typing.Union[None, bytes, typing.Dict[int, bytes]]

    def add_interp_section(
        self, module: gtirb.Module, contents: InterpSection, address: int
    ) -> gtirb.Section:
        """
        Add an allocated PROGBITS .interp section, as ddisasm produces it.
        """
        if not isinstance(contents, dict):
            contents = {0: contents} if contents else {}
        section, bi = gth.add_section(module, ".interp", address=address)
        SHT_PROGBITS, SHF_ALLOC = 1, 2
        module.aux_data["sectionProperties"].data[section.uuid] = (
            SHT_PROGBITS,
            SHF_ALLOC,
        )
        for offset, data in sorted(contents.items()):
            if offset:
                bi = gtirb.ByteInterval(contents=b"", address=address + offset)
                bi.section = section
            gth.add_data_block(bi, data, {})
        return section

    def build_interp_ir(
        self,
        interps: typing.Sequence[InterpSection],
        binary_type: typing.Sequence[str] = ("DYN", "PIE"),
        add_dynamic_section: bool = True,
    ) -> typing.Tuple[gtirb.IR, gtirb.Module]:
        """
        Build a basic IR with one .interp section per entry in `interps`.

        With `add_dynamic_section`, a .dynamic section is added (and
        libc.so.6 is linked), so that the pretty-printer treats the module
        as dynamically linked and selects the complete policy rather than
        the static one.
        """
        ir, module, _ = self.build_basic_ir()
        module.aux_data["binaryType"].data = list(binary_type)
        if add_dynamic_section:
            gth.add_section(module, ".dynamic", address=0x20000)
            # Without any shared library, a non-PIE executable gets no
            # dynamic sections, and so no .interp, at all.
            module.aux_data["libraries"].data.append("libc.so.6")
        for i, contents in enumerate(interps):
            self.add_interp_section(module, contents, 0x30000 + i * 0x1000)
        return ir, module

    def interp_bytes(self, path: Path) -> typing.Optional[bytes]:
        """
        Return the contents of the binary's .interp section, or None if it
        has none.
        """
        sections = self.readelf(path, "--section-headers", "--wide").stdout
        if not re.search(r"\]\s+\.interp\s", sections):
            return None
        out = path.with_suffix(".interp")
        subprocess.run(
            ["objcopy", "-O", "binary", "--only-section=.interp", path, out],
            check=True,
        )
        return out.read_bytes()

    def assert_interpreter(self, path: Path, contents: bytes):
        """
        Assert that the binary's .interp holds exactly `contents`, and that
        PT_INTERP, which is what the loader reads, points to it. PT_INTERP is
        missing if .interp is not an allocated section.
        """
        interp = contents.split(b"\x00")[0].decode()
        headers = self.readelf(path, "--program-headers", "--wide").stdout
        self.assertIn(f"Requesting program interpreter: {interp}]", headers)
        self.assertEqual(self.interp_bytes(path), contents)

    def assert_no_interpreter(self, path: Path):
        self.assertIsNone(self.interp_bytes(path))

    def interp_warnings(self, result) -> typing.List[str]:
        """
        Return the warnings about .interp that gtirb-pprinter printed.

        Tests only check whether such warnings are emitted.
        """
        return [
            line
            for line in result.completed_process.stderr.splitlines()
            if line.startswith("[WARNING]") and ".interp" in line
        ]

    def test_dynamic_linker(self):
        """
        Test that an executable's .interp is reproduced, with no duplicate
        entry from the linker.
        """
        for name, binary_type in self.EXECUTABLE_TYPES.items():
            with self.subTest(binary_type=name):
                # A non-default path, so the test cannot pass by accident
                # when the toolchain's default interpreter is used.
                ir, _ = self.build_interp_ir([self.CUSTOM_INTERP], binary_type)
                with self.binary_print(ir) as result:
                    self.assertEqual(self.interp_warnings(result), [])
                    self.assert_interpreter(result.path, self.CUSTOM_INTERP)

    def test_dynamic_linker_keeps_weak_symbols(self):
        """
        Test that an undefined weak symbol stays dynamic. This is what rules
        out printing .interp with --no-dynamic-linker: that would make the
        linker resolve the symbol to zero at link time.
        """
        ir, module = self.build_interp_ir([self.CUSTOM_INTERP])
        weak = gth.add_symbol(module, "weak_hook", gth.add_proxy_block(module))
        module.aux_data["elfSymbolInfo"].data[weak.uuid] = (
            0,
            "NOTYPE",
            "WEAK",
            "DEFAULT",
            0,
        )
        # GNU ld resolves an undefined weak symbol referenced from data to
        # zero in executables regardless, so reference it through the GOT:
        #    48 8b 05 00 00 00 00    mov    weak_hook@GOTPCREL(%rip), %rax
        text_bi = next(
            bi
            for section in module.sections
            if section.name == ".text"
            for bi in section.byte_intervals
        )
        gth.add_code_block(
            text_bi,
            b"\x48\x8b\x05\x00\x00\x00\x00",
            {
                3: gtirb.SymAddrConst(
                    0,
                    weak,
                    {
                        gtirb.SymbolicExpression.Attribute.GOT,
                        gtirb.SymbolicExpression.Attribute.PCREL,
                    },
                )
            },
        )

        with self.binary_print(ir) as result:
            dynsym = self.readelf(result.path, "--dyn-syms", "--wide").stdout
            self.assertRegex(dynsym, r"WEAK\s+DEFAULT\s+UND\s+weak_hook")
            relocs = self.readelf(result.path, "--relocs", "--wide").stdout
            self.assertIn("weak_hook", relocs)

    def test_dynamic_linker_absent(self):
        """
        Test that a GTIRB without .interp produces a binary without one, for
        executables (e.g. a static PIE) as well as shared objects.
        """
        types = dict(self.EXECUTABLE_TYPES, SHARED=["DYN", "SHARED"])
        for name, binary_type in types.items():
            with self.subTest(binary_type=name):
                ir, _ = self.build_interp_ir([], binary_type)
                with self.binary_print(ir) as result:
                    self.assert_no_interpreter(result.path)

    def test_interp_static(self):
        """
        Test that a static binary's .interp is printed and reproduced; the
        linker generates no .interp for static links.
        """
        ir, _ = self.build_interp_ir(
            [self.CUSTOM_INTERP], ["EXEC"], add_dynamic_section=False
        )
        self.assertIn(".interp", run_asm_pprinter(ir))
        with self.binary_print(ir) as result:
            self.assertEqual(self.interp_warnings(result), [])
            self.assert_interpreter(result.path, self.CUSTOM_INTERP)

    def test_interp_shared(self):
        """
        Test that a shared object's .interp is printed and reproduced byte
        for byte, since the linker ignores --dynamic-linker for shared
        objects.
        """
        contents = self.CUSTOM_INTERP + b"extra\x00"
        ir, _ = self.build_interp_ir([contents], ["DYN", "SHARED"])

        self.assertIn(".interp", run_asm_pprinter(ir))
        with self.binary_print(ir) as result:
            self.assertEqual(self.interp_warnings(result), [])
            self.assert_interpreter(result.path, contents)

    def test_interp_not_printed(self):
        """
        Test that an executable's .interp is never printed in the assembly,
        not even with --keep-section, since the linker generates it.
        """
        ir, _ = self.build_interp_ir([self.CUSTOM_INTERP])
        for args in (
            [],
            ["--policy", "dynamic"],
            ["--policy", "complete"],
            ["--keep-section", ".interp"],
        ):
            with self.subTest(args=args):
                self.assertNotIn(".interp", run_asm_pprinter(ir, args))

    def test_dynamic_linker_malformed(self):
        """
        Test what the binary's .interp holds when the GTIRB's cannot be passed
        to the linker as is, and that a warning is emitted.
        """
        path = self.CUSTOM_INTERP
        cases = (
            # (.interp sections, binary's .interp)
            ([b"\x00"], b"\x00"),  # Empty path: reproduced exactly.
            ([None], b"\x00"),  # Empty section: nearest is an empty path.
            ([path.rstrip(b"\x00")], path),  # Not NUL-terminated.
            # Data after the path, without and with a final NUL.
            ([path + b"junk"], path),
            ([path + b"junk\x00"], path),
            # Multiple sections are concatenated: the first path wins.
            ([b"/opt/one\x00", b"/opt/two\x00"], b"/opt/one\x00"),
            # A gap between byte intervals is skipped.
            ([{0: b"/opt/gap", 0x10: b"/ld.so\x00"}], b"/opt/gap/ld.so\x00"),
        )
        for sections, expected in cases:
            with self.subTest(sections=sections):
                ir, _ = self.build_interp_ir(sections)
                with self.binary_print(ir) as result:
                    self.assertTrue(self.interp_warnings(result))
                    self.assert_interpreter(result.path, expected)

    def test_dynamic_linker_uninitialized(self):
        """
        Test that bytes past a byte interval's initialized size read as
        zeros, so they can terminate the interpreter path.
        """
        ir, module = self.build_interp_ir([b"/opt/u"])
        interp = next(s for s in module.sections if s.name == ".interp")
        next(iter(interp.byte_intervals)).size = 16
        with self.binary_print(ir) as result:
            # The zeros after the path cannot be passed to the linker.
            self.assertTrue(self.interp_warnings(result))
            self.assert_interpreter(result.path, b"/opt/u\x00")

    def test_interp_skip_section(self):
        """
        Test that --skip-section .interp gives the linker's default: some
        interpreter for executables, none for shared objects.
        """
        ir, _ = self.build_interp_ir([self.CUSTOM_INTERP], ["DYN", "PIE"])
        with self.binary_print(ir, "--skip-section", ".interp") as result:
            interp = self.interp_bytes(result.path)
            self.assertIsNotNone(interp)
            self.assertNotEqual(interp, self.CUSTOM_INTERP)

        ir, _ = self.build_interp_ir([self.CUSTOM_INTERP], ["DYN", "SHARED"])
        with self.binary_print(ir, "--skip-section", ".interp") as result:
            self.assert_no_interpreter(result.path)

    def test_dynamic_linker_user_override(self):
        """
        Test that a dynamic linker given in --compiler-args takes precedence,
        whether or not the GTIRB has .interp.
        """
        user_interp = b"/user/lib/ld-user.so.1\x00"
        user_arg = "--compiler-args=-Wl,--dynamic-linker=" + (
            user_interp.rstrip(b"\x00").decode()
        )
        for interps in ([self.CUSTOM_INTERP], []):
            with self.subTest(has_interp=bool(interps)):
                ir, _ = self.build_interp_ir(interps)
                with self.binary_print(ir, user_arg) as result:
                    self.assert_interpreter(result.path, user_interp)

    def test_export_dynamic(self):
        """
        Test that we pass -Wl,--dynamic-list for any global/visible/exported
        symbols.
        """

        ir, module = gth.create_test_module(
            gtirb.Module.FileFormat.ELF,
            gtirb.Module.ISA.X64,
            ["DYN", "PIE"],
        )

        # Add a .dynamic section (which gtirb-pprinter uses for detecting
        # static vs. dynamic binaries)
        gth.add_section(module, ".dynamic")

        # Build code blocks
        section_flags = {
            gtirb.Section.Flag.Readable,
            gtirb.Section.Flag.Executable,
            gtirb.Section.Flag.Loaded,
            gtirb.Section.Flag.Initialized,
        }

        #    48 31 ff                xor    %rdi,%rdi
        #    0f 05                   syscall
        code_bytes = b"\x48\x31\xff\x0f\x05"
        (section, section_bi) = gth.add_section(
            module, ".text", address=0x10000, flags=section_flags
        )
        exported_symbols = [
            ("_start", "GLOBAL"),
            ("f2_symbol", "GLOBAL"),
            ("f2_symbol_weak", "WEAK"),
            ("f3_symbol", "GLOBAL"),
        ]
        # Add global/weak exported symbols
        for index, (symbol_name, binding) in enumerate(exported_symbols):
            block = gth.add_code_block(section_bi, code_bytes, {})
            symbol = gth.add_symbol(module, symbol_name, block)
            module.aux_data["elfSymbolInfo"].data[symbol.uuid] = (
                0,
                "FUNC",
                binding,
                "DEFAULT",
                0,
            )
            module.aux_data["elfSymbolTabIdxInfo"].data[symbol.uuid] = [
                (".symtab", index),
                (".dynsym", index),
            ]

        # Add global hidden non exported symbols
        for index, symbol_name in enumerate(
            ["f4_symbol", "f5_symbol"], start=3
        ):
            block = gth.add_code_block(section_bi, code_bytes, {})

            symbol = gth.add_symbol(module, symbol_name, block)
            module.aux_data["elfSymbolInfo"].data[symbol.uuid] = (
                0,
                "FUNC",
                "GLOBAL",
                "HIDDEN",
                0,
            )
            module.aux_data["elfSymbolTabIdxInfo"].data[symbol.uuid] = [
                (".symtab", index)
            ]

        # Add a global visible non exported symbol
        block = gth.add_code_block(section_bi, code_bytes, {})

        symbol = gth.add_symbol(module, "f6_symbol", block)
        module.aux_data["elfSymbolInfo"].data[symbol.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )
        module.aux_data["elfSymbolTabIdxInfo"].data[symbol.uuid] = [
            (".symtab", 5)
        ]

        module.aux_data["libraries"].data.extend(["libc.so"])

        # Build binary
        with self.binary_print(ir) as result:
            self.assertIn(
                "-Wl,--dynamic-list=", result.completed_process.stdout
            )
            dynsym = self.readelf(result.path, "--dyn-syms")
            symtab = self.readelf(result.path, "--syms")

            # All the symbols in dynsym have been exported
            self.assert_readelf_syms(
                dynsym.stdout,
                ("FUNC", "GLOBAL", "DEFAULT", "_start"),
                ("FUNC", "GLOBAL", "DEFAULT", "f2_symbol"),
                ("FUNC", "WEAK", "DEFAULT", "f2_symbol_weak"),
                ("FUNC", "GLOBAL", "DEFAULT", "f3_symbol"),
            )
            # The hidden global are not exported
            self.assertNotIn("f4_symbol", dynsym.stdout)
            self.assertNotIn("f5_symbol", dynsym.stdout)
            # The hidden global symbols remain as the same in .symtab.
            self.assert_readelf_syms(
                symtab.stdout,
                ("FUNC", "GLOBAL", "HIDDEN", "f4_symbol"),
                ("FUNC", "GLOBAL", "HIDDEN", "f5_symbol"),
            )

    def test_skip_dynamic_section(self):
        """
        Test that the a non-empty .dynamic section is skipped.
        """
        ir, module, _ = self.build_basic_ir()

        # Mimic layout redirecting _DYNAMIC to a zero-sized block.
        _, bi = gth.add_section(module, ".dynamic")
        block = gtirb.DataBlock(offset=0, size=0, byte_interval=bi)
        gtirb.Symbol(name="_DYNAMIC", payload=block, module=module)

        section_re = r"(?m)^\s*\.section\s+\.dynamic\b"
        label_re = r"(?m)^_DYNAMIC:"

        # Sanity check: when .dynamic is kept, the section and label are
        # printed, so the assertions below are meaningful.
        asm = run_asm_pprinter(ir, ["--keep-section", ".dynamic"])
        self.assertRegex(asm, section_re)
        self.assertRegex(asm, label_re)

        for policy in ("dynamic", "complete"):
            with self.subTest(policy=policy):
                asm = run_asm_pprinter(ir, ["--policy", policy])
                self.assertNotRegex(
                    asm,
                    section_re,
                    msg=f"The .dynamic section should not be printed "
                    f"under the {policy} policy",
                )
                self.assertNotRegex(
                    asm,
                    label_re,
                    msg=f"_DYNAMIC should not be printed "
                    f"under the {policy} policy",
                )

    def subtest_elf_stack_properties(self, stack_size: int, stack_exec: bool):
        """
        Test generating `-Wl,-z,stack-size` and `-z,-execstack`
        """
        ir, module, _ = self.build_basic_ir()

        module.aux_data["elfStackSize"] = gtirb.AuxData(
            type_name="uint64_t", data=stack_size
        )
        module.aux_data["elfStackExec"] = gtirb.AuxData(
            type_name="bool", data=stack_exec
        )

        with self.binary_print(ir) as result:
            segments = self.readelf(result.path, "--segments", "--wide")
            match = self.assertRegexMatch(
                segments.stdout,
                # Type,Offset,VirtAddr,PhysAddr,FileSize,MemSize,Flg,Align
                r"GNU_STACK\s+(?:0x0+\s+){4}(0x[\da-f]+)\s+(R?W?E?)\s+"
                r"0x[\da-f]+",
            )

            self.assertEqual(int(match.group(1), 16), stack_size)
            self.assertEqual(match.group(2), "RWE" if stack_exec else "RW")

    def test_elf_stack_properties(self):
        """
        Set up subtests ELF stack properties
        """
        subtests = (
            # Size, Exec?
            (0x200000, True),
            (0x400000, False),
        )

        for stack_size, stack_exec in subtests:
            with self.subTest(stack_size=stack_size, stack_exec=stack_exec):
                self.subtest_elf_stack_properties(stack_size, stack_exec)

    def test_elf_soname_property(self):
        """
        Test generating `-Wl,-soname`
        """
        ir, module, _ = self.build_basic_ir()

        module.aux_data["elfSoname"] = gtirb.AuxData(
            type_name="string", data="mylib.so"
        )

        with self.binary_print(ir, "-S") as result:
            readelf = self.readelf(result.path, "-d")
            self.assertRegexMatch(
                readelf.stdout,
                r"\(SONAME\)\s+Library soname:\s+\[mylib\.so\]\s+",
            )

    def test_dummyso_arm(self):
        """
        Test printing a simple ARM GTIRB with --dummy-so.
        """
        ir, module = gth.create_test_module(
            gtirb.Module.FileFormat.ELF,
            gtirb.Module.ISA.ARM,
            ["DYN", "PIE"],
        )
        text_section, text_bi = gth.add_text_section(module)

        gth.add_section(module, ".dynamic")

        proxy_a = gth.add_proxy_block(module)
        symbol_a = gth.add_symbol(module, "a", proxy_a)
        se_a = gtirb.SymAddrConst(
            0, symbol_a, {gtirb.SymbolicExpression.Attribute.PLT}
        )

        cb = gth.add_code_block(
            text_bi,
            b"\x00\x00\x00\xeb"  # bl  a@plt
            b"\x00\x00\xa0\xe3"  # mov r0, #0
            b"\x01\x70\xa0\xe3"  # mov r7, #1
            b"\x00\x00\x00\xef",  # svc 0
            {0: se_a},
        )
        symbol_start = gth.add_symbol(module, "_start", cb)

        module.aux_data["libraries"].data.extend(["libmya.so"])

        module.aux_data["elfSymbolInfo"].data[symbol_start.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )
        module.aux_data["elfSymbolInfo"].data[symbol_a.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )

        with self.binary_print(
            ir, "--dummy-so", "yes", "--use-gcc", "arm-linux-gnueabihf-gcc"
        ) as result:
            self.assert_readelf_syms(
                result.path,
                ("FUNC", "GLOBAL", "DEFAULT", "a"),
            )

    def subtest_dummyso_x86_32(self, legacy: bool, obj: bool):
        """
        Test printing a simple x86-32 GTIRB with --dummy-so.

        If `legacy` is enabled, the `__x86.get_pc_thunk.bx` symbol is
        constructed as if ddisasm considered it to be `abi_intrinsic`.

        If `obj` is enabled, `--object` is passed to the binary printer to
        test printing object files.
        """
        ir, module = gth.create_test_module(
            gtirb.Module.FileFormat.ELF,
            gtirb.Module.ISA.IA32,
            ["DYN", "PIE"],
        )
        text_section, text_bi = gth.add_text_section(module)

        gth.add_section(module, ".dynamic")

        thunk_cb = gth.add_code_block(
            text_bi, b"\x8b\x1c\x24" b"\xc3"  # mov EBX, DWORD PTR [ESP]  # ret
        )

        thunk_name = "__x86.get_pc_thunk.bx"
        if legacy:
            symbol_get_pc_thunk = gth.add_symbol(
                module, thunk_name + "_copy", thunk_cb
            )
            proxy_thunk = gth.add_proxy_block(module)
            symbol_thunk_proxy = gth.add_symbol(
                module, thunk_name, proxy_thunk
            )
            module.aux_data["symbolForwarding"].data[
                symbol_get_pc_thunk.uuid
            ] = symbol_thunk_proxy
        else:
            symbol_get_pc_thunk = gth.add_symbol(module, thunk_name, thunk_cb)
        se_get_pc_thunk = gtirb.SymAddrConst(0, symbol_get_pc_thunk)

        proxy_a = gth.add_proxy_block(module)
        symbol_a = gth.add_symbol(module, "a", proxy_a)
        se_a = gtirb.SymAddrConst(
            0, symbol_a, {gtirb.SymbolicExpression.Attribute.PLT}
        )

        cb = gth.add_code_block(
            text_bi,
            b"\xe8\x00\x00\x00\x00"  # calll  __x86.get_pc_thunk.bx
            b"\xe8\x00\x00\x00\x00"  # calll  a@plt
            b"\xb8\x01\x00\x00\x00"  # movl   $1,%eax
            b"\x31\xdb"  # xor    $ebx,%ebx
            b"\xcd\x80",  # int    $0x80
            {1: se_get_pc_thunk, 5: se_a},
        )
        symbol_start = gth.add_symbol(module, "_start", cb)

        module.aux_data["libraries"].data.extend(["libmya.so"])

        module.aux_data["elfSymbolInfo"].data[symbol_start.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )
        module.aux_data["elfSymbolInfo"].data[symbol_a.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "DEFAULT",
            0,
        )
        module.aux_data["elfSymbolInfo"].data[symbol_get_pc_thunk.uuid] = (
            0,
            "FUNC",
            "GLOBAL",
            "HIDDEN",
            0,
        )

        # Configure _start as un-exported to prevent the binary-printer from
        # generating --export-dynamic, which results in unexpected symbol
        # binding/visibility for __x86.get_pc_thunk.bx. See gtirb-pprinter#227
        module.aux_data["elfSymbolTabIdxInfo"].data[symbol_start.uuid] = [
            (".symtab", 0)
        ]

        extra_args = []
        if obj:
            extra_args.append("--object")

        with self.binary_print(ir, "--dummy-so", "yes", *extra_args) as result:
            readelf_dynsyms = self.readelf(result.path, "--dyn-syms").stdout
            readelf_symbols = self.readelf(result.path, "--symbols").stdout

            if not obj:
                self.assert_readelf_syms(
                    readelf_dynsyms,
                    ("FUNC", "GLOBAL", "DEFAULT", "a"),
                )

            self.assertNotIn("__x86.get_pc_thunk.bx", readelf_dynsyms)
            self.assert_readelf_syms(
                readelf_symbols,
                ("FUNC", "GLOBAL", "HIDDEN", "__x86.get_pc_thunk.bx"),
            )

    def test_dummyso_x86_32(self):
        """
        Set up subtests for x86-32 GTIRB with --dummy-so.
        """
        cases = (
            # legacy, object
            (True, False),
            (False, False),
            (False, True),
            (True, True),
        )

        for legacy, obj in cases:
            with self.subTest(legacy=legacy, obj=obj):
                self.subtest_dummyso_x86_32(legacy, obj)
