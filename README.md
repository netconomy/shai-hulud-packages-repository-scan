# Shai-Hulud Repository Scanner

This is a command-line interface (CLI) tool to scan GitLab projects or local repositories for forbidden npm packages and other project anomalies like missing lock files.

## <a name="toc"></a>Table of Contents

- [Installation](#installation)
- [Usage](#usage)
  - [Verify GitLab Repositories](#verify-gitlab)
  - [Verify a Local Repository](#verify-local)
- [Configuration](#configuration)
  - [Forbidden Packages](#forbidden-packages)

## <a name="installation"></a>Installation

Currently, you need to build the tool from the source:

```bash
go build .
```

This will create a `shai-hulud-packages-repository-scan` executable.

## <a name="usage"></a>Usage

The primary use of this tool is to scan for forbidden packages.

### <a name="verify-gitlab"></a>Verify GitLab Repositories

To scan all projects within a GitLab group, you need to provide a GitLab group ID and a `GITLAB_TOKEN` environment variable.

```bash
export GITLAB_TOKEN="your_gitlab_token"
./shai-hulud-packages-repository-scan verify-gitlab-repos --groupID <your-group-id>
```

**Flags:**

- `--groupID`: **(Required)** The ID of the GitLab group to scan.
- `--dryrun`: (Optional) If set to `false`, the tool will write the processed projects to the findings files. Defaults to `true`.

The tool will clone the repositories into a `checkout` directory and scan them.

### <a name="verify-local"></a>Verify a Local Repository

To scan a local repository:

```bash
./shai-hulud-packages-repository-scan verify-local-repo --repoPath /path/to/your/repo
```

**Flags:**

- `--repoPath`: **(Required)** The file path to the local Git repository.
- `--allBranches`: (Optional) If set to `true` (the default), all branches in the repository will be scanned.

## <a name="configuration"></a>Configuration

### <a name="forbidden-packages"></a>Forbidden Packages

The list of forbidden packages is defined in a file named `shai-hulud-2-packages.csv`. This file must be in the same directory as the executable.

The CSV file has two columns: `Name` and `Version`.

Example `shai-hulud-2-packages.csv`:

```csv
Name,Version
react,16.8.0
lodash,4.17.20
```
