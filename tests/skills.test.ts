/**
 * Agent skills (skills/<feature>/SKILL.md and the skills/SKILL.md hub).
 *
 * A release records the SDK version in every skill through `.shiprc`. That
 * only bumps the files it lists, and only when the stamp equals the last
 * release. A skill that is unlisted or stamped with another version would keep
 * a stale version without any error, so these tests fail instead. Files are
 * read as TEXT (never imported).
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const read = (file: string): string =>
  readFileSync(resolve(__dirname, "..", file), "utf8");

// `.version` holds the last release (v4.35.0, or v4.36.0-beta.0). The .shiprc
// pattern only writes MAJOR.MINOR.PATCH, so compare without the prerelease.
const release = read(".version").trim().replace(/^v/, "").split("-")[0];

const SHIPRC_PATTERN = "library_version: {MAJOR}.{MINOR}.{PATCH}";
const FRONTMATTER = /^---\n([\s\S]*?)\n---\n/;

const skillsDir = resolve(__dirname, "..", "skills");
const skills = readdirSync(skillsDir).filter((name) =>
  statSync(resolve(skillsDir, name)).isDirectory()
);

const frontmatter = (file: string): string =>
  read(file).match(FRONTMATTER)?.[1] ?? "";

const stamp = (fm: string): string | undefined =>
  fm.match(/^ {2}library_version: (\S+)$/m)?.[1];

describe("agent skills", () => {
  it.each(skills)("%s: valid frontmatter, current version", (skill) => {
    const fm = frontmatter(`skills/${skill}/SKILL.md`);
    expect(fm.match(/^name: (\S+)$/m)?.[1]).toBe(skill);
    expect(fm).toMatch(/^description: \S/m);
    expect(stamp(fm)).toBe(release);
  });

  it("the skills hub names the current version", () => {
    expect(stamp(frontmatter("skills/SKILL.md"))).toBe(release);
    expect(read("skills/SKILL.md")).toContain(`Targets v${release} of`);
  });

  it(".shiprc bumps exactly the skills on disk", () => {
    const files: Record<string, string[]> = JSON.parse(read(".shiprc")).files;
    const listed = Object.keys(files)
      .filter((file) => /^skills\/[^/]+\/SKILL\.md$/.test(file))
      .sort();
    const onDisk = skills.map((skill) => `skills/${skill}/SKILL.md`).sort();

    expect(listed).toEqual(onDisk);

    // A bare [] entry would rewrite every occurrence of the version in a skill.
    const wrongPattern = listed.filter(
      (file) => JSON.stringify(files[file]) !== JSON.stringify([SHIPRC_PATTERN])
    );
    expect(wrongPattern).toEqual([]);

    // The hub states the version twice: in its frontmatter and in its text.
    expect(files["skills/SKILL.md"]).toContain(SHIPRC_PATTERN);
    expect(files["skills/SKILL.md"]).toHaveLength(2);

    // ship builds a shell `sed` command from each pattern, so a backtick, quote,
    // `$`, `\` or `/` in one breaks it: the shell runs backticks as a command,
    // and the substitution then silently matches nothing.
    const unsafe = [...listed, "skills/SKILL.md"]
      .flatMap((file) => files[file] ?? [])
      .filter((pattern) => /[`"$\\/]/.test(pattern));
    expect(unsafe).toEqual([]);
  });

  it("is included in the published package", () => {
    expect(JSON.parse(read("package.json")).files).toContain("skills");
  });
});
