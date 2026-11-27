"""Finding the game whatever JDK hosts it, and the elevation decision."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import elevate, java


class JavaProcessTests(unittest.TestCase):
    def test_javaw_and_java_are_java_processes(self):
        self.assertTrue(java.is_java_process("javaw.exe"))
        self.assertTrue(java.is_java_process("JAVA.EXE"))

    def test_bedrock_and_launcher_names(self):
        self.assertTrue(java.is_java_process("minecraft.windows.exe"))
        self.assertTrue(java.is_launcher("MinecraftLauncher.exe"))

    def test_other_binaries_are_not(self):
        self.assertFalse(java.is_java_process("explorer.exe"))
        self.assertFalse(java.is_java_process(""))


class GameMarkerTests(unittest.TestCase):
    """The screenshot case: game under a third-party JDK, no launcher in sight."""

    def test_window_title_alone_identifies_the_game(self):
        title = "Minecraft* 1.21.11 - Multiplayer (3rd-party Server)"
        self.assertTrue(java.looks_like_game("", title))

    def test_zulu_hosted_game_is_found_by_title(self):
        is_game, why = java.classify(
            "javaw.exe",
            command="",
            title="Minecraft 1.21.11",
            size=0,
        )
        self.assertTrue(is_game)
        self.assertEqual(why, "window title")

    def test_command_line_identifies_the_game(self):
        cmd = r'"C:\Program Files\Zulu\zulu-21\bin\javaw.exe" -cp ... net.minecraft.client.main.Main'
        self.assertTrue(java.looks_like_game(cmd, ""))

    def test_a_plain_server_jar_is_not_the_game(self):
        cmd = r'"C:\Program Files\Java\jdk-21\bin\java.exe" -Xmx2G -jar paper.jar nogui'
        self.assertFalse(java.looks_like_game(cmd, ""))

    def test_a_server_under_a_minecraft_path_is_not_the_client(self):
        # A real command line from the machine this was written on: the word
        # "minecraft" is in the folder, not in the game.
        cmd = (
            r"C:\Users\someone\.superbot\minecraft\runtime\java-runtime-epsilon\bin\java.exe "
            r"-Djava.awt.headless=true -jar C:\Users\someone\minecraft\servers\default\server.jar "
            r"--nogui --pidFile server.pid"
        )
        self.assertFalse(java.looks_like_game(cmd, ""))
        self.assertTrue(java.is_server(cmd))

    def test_a_modrinth_launch_of_the_client_is_the_game(self):
        cmd = (
            r'"C:\Users\someone\AppData\Roaming\ModrinthApp\meta\java_versions'
            r'\zulu21.54.201-ca-jre21.0.13.1-win_x64\bin\javaw.exe" '
            r"-XX:HeapDumpPath=MojangTricksIntelDriversForPerformance_javaw.exe_minecraft.exe.heapdump "
            r"-Djava.library.path=C:\Users\someone\AppData\Roaming\ModrinthApp\meta\natives\1.21.11"
        )
        self.assertTrue(java.looks_like_game(cmd, ""))

    def test_a_large_heap_with_no_markers_is_flagged_as_a_guess(self):
        is_game, why = java.classify("javaw.exe", "", "", 400 * 1024 * 1024)
        self.assertTrue(is_game)
        self.assertEqual(why, "heap size")

    def test_a_small_unmarked_process_is_not_flagged(self):
        is_game, _why = java.classify("java.exe", "", "", 60 * 1024 * 1024)
        self.assertFalse(is_game)

    def test_a_launcher_is_not_the_game_itself(self):
        is_game, why = java.classify("MinecraftLauncher.exe", "", "Minecraft Launcher 3.0", 0)
        self.assertFalse(is_game)
        self.assertEqual(why, "")


class RuntimeLabelTests(unittest.TestCase):
    def test_product_name_wins_and_reads_like_task_manager(self):
        self.assertEqual(
            java.runtime_label(r"C:\Program Files\Zulu\zulu-21\bin\javaw.exe", "Zulu Platform x64 Architecture"),
            "Zulu Platform x64 Architecture",
        )

    def test_generic_product_falls_back_to_the_install_path(self):
        self.assertEqual(
            java.runtime_label(r"C:\Program Files\Eclipse Adoptium\jdk-21\bin\javaw.exe", "Java(TM) Platform SE binary"),
            "Eclipse Temurin",
        )

    def test_zulu_path_is_named_without_a_version_resource(self):
        self.assertEqual(
            java.runtime_label(r"C:\Program Files\Zulu\zulu-21\bin\javaw.exe", ""),
            "Zulu Platform",
        )

    def test_unknown_runtime_still_gets_a_label(self):
        self.assertEqual(java.runtime_label("", ""), "Java")


class DiscoverTests(unittest.TestCase):
    """Both the game and an unrelated java app on one machine."""

    PROCS = [
        {"pid": 100, "ppid": 4, "name": "javaw.exe"},
        {"pid": 200, "ppid": 4, "name": "java.exe"},
        {"pid": 300, "ppid": 4, "name": "explorer.exe"},
        {"pid": 400, "ppid": 4, "name": "MinecraftLauncher.exe"},
        {"pid": 500, "ppid": 4, "name": "java.exe"},
    ]
    TITLES = {
        100: "Minecraft* 1.21.11 - Multiplayer (3rd-party Server)",
        200: "IntelliJ IDEA",
        300: "Program Manager",
    }
    DETAILS = {
        100: {"path": r"C:\Program Files\Zulu\zulu-21\bin\javaw.exe", "size": 900 * 1024 * 1024, "command": ""},
        200: {"path": r"C:\Program Files\Eclipse Adoptium\jdk-21\bin\java.exe", "size": 90 * 1024 * 1024, "command": ""},
        400: {"path": r"C:\Program Files\Minecraft\launcher.exe", "size": 40 * 1024 * 1024, "command": ""},
        500: {
            "path": r"C:\Users\someone\minecraft\runtime\bin\java.exe",
            "size": 317 * 1024 * 1024,
            "command": r"java.exe -jar C:\Users\someone\minecraft\servers\default\server.jar --nogui",
        },
    }

    def find(self):
        return java.discover(procs=self.PROCS, titles=self.TITLES, details=self.DETAILS)

    def test_the_zulu_game_is_the_only_game(self):
        games = java.games(procs=self.PROCS, titles=self.TITLES, details=self.DETAILS)
        self.assertEqual([g["pid"] for g in games], [100])

    def test_the_runtime_is_named(self):
        found = {p["pid"]: p for p in self.find()}
        self.assertIn("Zulu", found[100]["runtime"])
        self.assertIn("Temurin", found[200]["runtime"])

    def test_non_java_processes_are_left_out(self):
        self.assertNotIn(300, [p["pid"] for p in self.find()])

    def test_the_launcher_is_marked_as_a_launcher(self):
        found = {p["pid"]: p for p in self.find()}
        self.assertTrue(found[400]["launcher"])
        self.assertFalse(found[400]["is_game"])

    def test_the_other_java_app_is_listed_but_not_a_game(self):
        found = {p["pid"]: p for p in self.find()}
        self.assertFalse(found[200]["is_game"])

    def test_a_server_is_marked_as_a_server_not_the_game(self):
        found = {p["pid"]: p for p in self.find()}
        self.assertTrue(found[500]["server"])
        self.assertFalse(found[500]["is_game"])

    def test_only_the_client_is_a_game_when_a_server_is_also_up(self):
        games = java.games(procs=self.PROCS, titles=self.TITLES, details=self.DETAILS)
        self.assertEqual([g["pid"] for g in games], [100])


class ElevationTests(unittest.TestCase):
    def test_an_elevated_run_never_prompts(self):
        self.assertFalse(elevate.needs_elevation(True, ["--scan"]))

    def test_a_plain_run_prompts(self):
        self.assertTrue(elevate.needs_elevation(False, ["--scan"]))

    def test_no_elevate_is_respected(self):
        self.assertFalse(elevate.needs_elevation(False, ["--scan", elevate.SKIP_FLAG]))

    def test_the_elevated_marker_stops_a_prompt_loop(self):
        self.assertFalse(elevate.needs_elevation(False, [elevate.ELEVATED_FLAG]))

    def test_the_relaunch_carries_the_marker_and_drops_the_skip_flag(self):
        command = elevate.relaunch_command(["--scan", elevate.SKIP_FLAG])
        self.assertIn(elevate.ELEVATED_FLAG, command)
        self.assertNotIn(elevate.SKIP_FLAG, command)
        self.assertIn("--scan", command)

    def test_arguments_with_spaces_survive_the_relaunch(self):
        from core.winapi import quote_arg

        self.assertEqual(quote_arg("--path"), "--path")
        self.assertEqual(quote_arg(r"C:\Program Files\Zulu\javaw.exe"), r'"C:\Program Files\Zulu\javaw.exe"')

    def test_a_declined_prompt_is_reported_not_raised(self):
        # A fake relauncher, so the test never opens a real UAC dialog.
        outcome = elevate.ensure_admin(["x"], admin=False, relaunch=lambda command: False)
        self.assertEqual(outcome, elevate.DECLINED)

    def test_an_accepted_prompt_hands_the_run_over(self):
        seen = []

        def relaunch(command):
            seen.append(command)
            return True

        outcome = elevate.ensure_admin(["--scan"], admin=False, relaunch=relaunch)
        self.assertEqual(outcome, elevate.RELAUNCHED)
        self.assertIn("--scan", seen[0])

    def test_an_admin_run_does_not_relaunch_at_all(self):
        outcome = elevate.ensure_admin(["--scan"], admin=True, relaunch=lambda command: True)
        self.assertEqual(outcome, elevate.ALREADY)


if __name__ == "__main__":
    unittest.main()
