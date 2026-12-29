"""Every GitHub Actions workflow parses as YAML, with triggers and jobs. GitHub can't run a workflow it can't parse,
and says so only as a failed run with no jobs on every push ("a workflow file issue"), whatever the file's triggers:
release.yml did that from a step name with a colon in it, unnoticed until a release would have failed. And
.gitattributes marks nothing export-ignore, which would hide the workflows from OpenSSF Scorecard."""
import glob
import os
import unittest

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
WORKFLOWS = sorted(glob.glob(os.path.join(os.path.dirname(HERE), ".github", "workflows", "*.y*ml")))
SYSTEMS = ["12", "13", "24.04", "26.04"]  # what install.sh supports: Debian, then Ubuntu


class Workflows(unittest.TestCase):
    def test_there_are_workflows(self):
        names = [os.path.basename(f) for f in WORKFLOWS]
        for want in ("ci.yml", "release.yml"):
            self.assertIn(want, names)

    def test_each_parses_with_triggers_and_jobs(self):
        for f in WORKFLOWS:
            with self.subTest(os.path.basename(f)):
                with open(f, encoding="utf-8") as fh:
                    doc = yaml.safe_load(fh)   # a parse error fails here, with the line and column
                self.assertIsInstance(doc, dict)
                # YAML 1.1 (PyYAML) reads the key `on` as true; GitHub reads it as "on"
                self.assertTrue("on" in doc or True in doc, "no triggers")
                self.assertIsInstance(doc.get("jobs"), dict, "no jobs")
                for job, spec in doc["jobs"].items():
                    for i, step in enumerate(spec.get("steps", [])):
                        self.assertIsInstance(step, dict, f"{job} step {i}")
                        if "name" in step:
                            self.assertIsInstance(step["name"], str, f"{job} step {i}'s name")

    def test_every_part_of_the_tests_runs_and_is_required(self):
        # ci.yml's parts must be 1/N to N/N, or some test files run nowhere; and the required checks, tests (12) and
        # tests (13), must run whatever happened and fail unless every part passed
        with open(os.path.join(os.path.dirname(HERE), ".github", "workflows", "ci.yml"), encoding="utf-8") as fh:
            jobs = yaml.safe_load(fh)["jobs"]
        matrix = jobs["tests-part"]["strategy"]["matrix"]
        n = len(matrix["part"])
        self.assertEqual(matrix, {"system": SYSTEMS, "part": [f"{i}/{n}" for i in range(1, n + 1)]})
        self.assertEqual(jobs["install"]["strategy"]["matrix"], {"system": SYSTEMS, "host": ["dedicated", "shared"]})
        step = jobs["tests-part"]["steps"][-1]
        self.assertEqual((step["env"], step["run"]), ({"PART": "${{ matrix.part }}"}, 'bash tests/run.sh "$PART"'))
        for spec in (jobs["tests-part"], *jobs["tests-part"]["steps"]):
            self.assertNotIn("continue-on-error", spec, "a failed part would count as passed")
        gate = jobs["tests"]
        self.assertEqual(gate["strategy"]["matrix"], {"system": ["12", "13"]})
        self.assertEqual((gate["needs"], gate["if"]), (["tests-part", "install", "python"], "${{ always() }}"))
        self.assertEqual(gate["steps"][0]["env"], {"RESULT": "${{ needs.tests-part.result }}"})
        self.assertIn("[[ $RESULT == success ]]", gate["steps"][0]["run"])
        self.assertEqual(gate["steps"][1]["env"],
                         {"INSTALL": "${{ needs.install.result }}", "PYTHON": "${{ needs.python.result }}"})
        self.assertIn("[[ $INSTALL == success && $PYTHON == success ]]", gate["steps"][1]["run"])
        # The required check docker: a matrix job's own checks have the processor in their names
        docker = jobs["docker"]
        self.assertNotIn("strategy", docker)
        self.assertEqual((docker["needs"], docker["if"]), ("docker-image", "${{ always() }}"))
        self.assertEqual(docker["steps"][0]["env"], {"RESULT": "${{ needs.docker-image.result }}"})
        self.assertIn("[[ $RESULT == success ]]", docker["steps"][0]["run"])
        for name in ("install", "python", "docker-image", "docker"):
            for spec in (jobs[name], *jobs[name]["steps"]):
                self.assertNotIn("continue-on-error", spec, "a failure would count as passed")

    def test_the_images_are_pinned_by_digest(self):
        # A tag can be moved to another image; a digest can't. Dependabot doesn't update a workflow's container:, so
        # these are changed by hand, in every job that has one
        with open(os.path.join(os.path.dirname(HERE), ".github", "workflows", "ci.yml"), encoding="utf-8") as fh:
            jobs = yaml.safe_load(fh)["jobs"]
        images = {name: job["container"] for name, job in jobs.items() if "container" in job}
        self.assertEqual(set(images), {"tests-part", "install"})
        self.assertEqual(len(set(images.values())), 1, "the jobs use different images")
        self.assertRegex(images["install"], r"^\$\{\{ matrix\.system == '12' && 'debian:12@sha256:[0-9a-f]{64}' "
                                            r"\|\| matrix\.system == '13' && 'debian:13@sha256:[0-9a-f]{64}' "
                                            r"\|\| matrix\.system == '24\.04' && 'ubuntu:24\.04@sha256:[0-9a-f]{64}' "
                                            r"\|\| 'ubuntu:26\.04@sha256:[0-9a-f]{64}' \}\}$")

    def test_a_release_needs_mains_ci_run(self):
        with open(os.path.join(os.path.dirname(HERE), ".github", "workflows", "release.yml"), encoding="utf-8") as fh:
            jobs = yaml.safe_load(fh)["jobs"]
        self.assertIn('bash tools/main-ci-passed.sh "$GITHUB_REPOSITORY" "$GITHUB_SHA"',
                      [s.get("run") for s in jobs["checks"]["steps"]])
        self.assertIn("checks", jobs["build"]["needs"])
        self.assertIn("build", jobs["publish"]["needs"])

    def test_the_docker_image_is_released_as_ci_builds_it(self):
        # On the same runners, by the same commands: CI's docker-image job is the only try release.yml's image steps get.
        # Still another build, with Debian's newest packages at the time
        docs = {}
        for name in ("ci.yml", "release.yml"):
            with open(os.path.join(os.path.dirname(HERE), ".github", "workflows", name), encoding="utf-8") as fh:
                docs[name] = yaml.safe_load(fh)["jobs"]
        ci, release = docs["ci.yml"]["docker-image"], docs["release.yml"]
        image, publish = release["image"], release["publish"]
        self.assertEqual(ci["strategy"]["matrix"]["runner"],
                         [row["runner"] for row in image["strategy"]["matrix"]["include"]])
        self.assertIn("image", publish["needs"])
        tested = "\n".join(s.get("run", "") for s in ci["steps"])
        pushed = "\n".join(s.get("run", "") for s in publish["steps"])
        self.assertIn("bash tests/docker-image.sh labgate-try", tested)
        for command in ('docker push -q "$name:$v-$a"',
                        'docker buildx imagetools create -t "$name:$v" "$name:$v-amd64" "$name:$v-arm64"',
                        "digest=$(docker buildx imagetools inspect \"$name:$v\" --format '{{.Manifest.Digest}}')"):
            with self.subTest(command):
                self.assertIn(command, tested)
                self.assertIn(command, pushed)
        # The job that can write runs nothing from the repository
        self.assertNotIn("actions/checkout", str(publish["steps"]))
        self.assertNotIn("docker run", pushed)
        self.assertNotIn("docker build ", pushed)

    def test_nothing_is_export_ignore(self):
        # GitHub's tarball of the repository honours export-ignore, and OpenSSF Scorecard reads the repository
        # through it: an ignored .github hides every workflow from it. release.yml leaves files out itself
        with open(os.path.join(os.path.dirname(HERE), ".gitattributes"), encoding="utf-8") as fh:
            rules = [line for line in fh if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual([line for line in rules if "export-ignore" in line], [])

    def test_the_release_tarball_leaves_ci_tests_and_dev_files_out(self):
        # With nothing export-ignore, release.yml's git archive pathspecs are all that keep these out of the tarball
        with open(os.path.join(os.path.dirname(HERE), ".github", "workflows", "release.yml"), encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        archive = [s["run"] for s in doc["jobs"]["build"]["steps"] if "git archive" in s.get("run", "")]
        self.assertEqual(len(archive), 1, "one build step runs git archive")
        for path in (".github", "tests", ".gitattributes", ".gitignore", "requirements-dev.txt", "ruff.toml",
                     "mcp/tests", ".shellcheckrc"):
            with self.subTest(path):
                self.assertIn(f"':(exclude){path}'", archive[0])

    def test_the_site_data_scan_runs_mains_scanner_and_allowlist(self):
        # A pull request that weakens tools/scan_site_data.py or adds to tools/site-data-allow can't pass its own scan:
        # CI runs main's copies, and never falls back to the checkout's scanner
        with open(os.path.join(os.path.dirname(HERE), ".github", "workflows", "ci.yml"), encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        run = "\n".join(s.get("run", "") for s in doc["jobs"]["site-data"]["steps"])
        self.assertIn('git show origin/main:tools/scan_site_data.py > "$RUNNER_TEMP/scan_site_data.py"\n', run)
        self.assertIn("git show origin/main:tools/site-data-allow", run)
        self.assertIn('python3 -I "$RUNNER_TEMP/scan_site_data.py" --history', run)
        self.assertNotIn("tools/scan-site-data.sh", run)
        self.assertEqual(run.count("tools/scan_site_data.py"), 1, "main's copy only: no fallback to the checkout's")


if __name__ == "__main__":
    unittest.main()
