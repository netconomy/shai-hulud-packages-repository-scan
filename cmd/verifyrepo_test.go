package cmd

import (
	"testing"
)

func TestCheckPnpmLock(t *testing.T) {
	tests := []struct {
		name              string
		content           string
		pkgName           string
		vulnerableVersion string
		want              bool
	}{
		{
			name:              "Variant 1: quoted",
			content:           "packages:\n  'csstype@3.2.3':\n    resolution: ...",
			pkgName:           "csstype",
			vulnerableVersion: "3.2.3",
			want:              true,
		},
		{
			name:              "Variant 2: unquoted",
			content:           "packages:\n  csstype@3.2.3:\n    resolution: ...",
			pkgName:           "csstype",
			vulnerableVersion: "3.2.3",
			want:              true,
		},
		{
			name:              "Variant 3: slash style",
			content:           "packages:\n  /csstype/3.2.3:\n    resolution: ...",
			pkgName:           "csstype",
			vulnerableVersion: "3.2.3",
			want:              true,
		},
		{
			name:              "Variant 3: scoped slash style",
			content:           "packages:\n  /@scope/pkg/3.2.3:\n    resolution: ...",
			pkgName:           "@scope/pkg",
			vulnerableVersion: "3.2.3",
			want:              true,
		},
		{
			name:              "Empty vulnerable version",
			content:           "packages:\n  'csstype@3.2.3':\n",
			pkgName:           "csstype",
			vulnerableVersion: "",
			want:              true,
		},
		{
			name:              "No match",
			content:           "packages:\n  other@1.0.0:\n",
			pkgName:           "csstype",
			vulnerableVersion: "3.2.3",
			want:              false,
		},
		{
			name:              "Wrong version",
			content:           "packages:\n  csstype@3.2.4:\n",
			pkgName:           "csstype",
			vulnerableVersion: "3.2.3",
			want:              false,
		},
		{
			name:              "Wrong version with slash",
			content:           "packages:\n  /csstype/3.2.4:\n",
			pkgName:           "csstype",
			vulnerableVersion: "3.2.3",
			want:              false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkPnpmLock([]byte(tt.content), tt.pkgName, tt.vulnerableVersion); got != tt.want {
				t.Errorf("checkPnpmLock() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCheckYarnLock(t *testing.T) {
	tests := []struct {
		name              string
		content           string
		pkgName           string
		vulnerableVersion string
		want              bool
	}{
		{
			name: "Standard match",
			content: `
lodash@^4.17.15:
  version "4.17.15"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz#b447f6670a0455bbfeedd11392eff330ea099541"
`,
			pkgName:           "lodash",
			vulnerableVersion: "4.17.15",
			want:              true,
		},
		{
			name: "Multiple versions line match",
			content: `
lodash@^4.17.15, lodash@^4.17.20:
  version "4.17.21"
`,
			pkgName:           "lodash",
			vulnerableVersion: "4.17.21",
			want:              true,
		},
		{
			name: "Quoted key match",
			content: `
"lodash@^4.17.15":
  version "4.17.15"
`,
			pkgName:           "lodash",
			vulnerableVersion: "4.17.15",
			want:              true,
		},
		{
			name: "Empty version (existence check)",
			content: `
lodash@^4.17.15:
  version "4.17.15"
`,
			pkgName:           "lodash",
			vulnerableVersion: "",
			want:              true,
		},
		{
			name: "Scoped package match",
			content: `
@types/react@^16.9.0:
  version "16.9.0"
`,
			pkgName:           "@types/react",
			vulnerableVersion: "16.9.0",
			want:              true,
		},
		{
			name: "No match",
			content: `
react@^16.0.0:
  version "16.0.0"
`,
			pkgName:           "lodash",
			vulnerableVersion: "4.17.15",
			want:              false,
		},
		{
			name: "Wrong version",
			content: `
lodash@^4.17.15:
  version "4.17.19"
`,
			pkgName:           "lodash",
			vulnerableVersion: "4.17.15",
			want:              false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkYarnLock([]byte(tt.content), tt.pkgName, tt.vulnerableVersion); got != tt.want {
				t.Errorf("checkYarnLock() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCheckPackageLockJSON(t *testing.T) {
	tests := []struct {
		name              string
		content           string
		pkgName           string
		vulnerableVersion string
		want              bool
	}{
		{
			name:              "V1 format - specific version match",
			content:           "{\n  \"name\": \"test-app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"express\": {\n      \"version\": \"4.17.1\",\n      \"resolved\": \"https://registry.npmjs.org/express/-/express-4.17.1.tgz\"\n    }\n  }\n}",
			pkgName:           "express",
			vulnerableVersion: "4.17.1",
			want:              true,
		},
		{
			name:              "V1 format - empty version (existence check)",
			content:           "{\n  \"name\": \"test-app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"express\": {\n      \"version\": \"4.17.1\",\n      \"resolved\": \"https://registry.npmjs.org/express/-/express-4.17.1.tgz\"\n    }\n  }\n}",
			pkgName:           "express",
			vulnerableVersion: "",
			want:              true,
		},
		{
			name:              "V2/V3 format - root package specific version match",
			content:           "{\n  \"name\": \"test-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 2,\n  \"packages\": {\n    \"\": {\n      \"name\": \"test-app\",\n      \"version\": \"1.0.0\",\n      \"dependencies\": {\n        \"lodash\": \"^4.17.21\"\n      }\n    },\n    \"node_modules/lodash\": {\n      \"version\": \"4.17.21\",\n      \"resolved\": \"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz\"\n    }\n  }\n}",
			pkgName:           "test-app",
			vulnerableVersion: "1.0.0",
			want:              true,
		},
		{
			name:              "V2/V3 format - root package empty version (existence check)",
			content:           "{\n  \"name\": \"test-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 2,\n  \"packages\": {\n    \"\": {\n      \"name\": \"test-app\",\n      \"version\": \"1.0.0\",\n      \"dependencies\": {\n        \"lodash\": \"^4.17.21\"\n      }\n    },\n    \"node_modules/lodash\": {\n      \"version\": \"4.17.21\",\n      \"resolved\": \"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz\"\n    }\n  }\n}",
			pkgName:           "test-app",
			vulnerableVersion: "",
			want:              true,
		},
		{
			name:              "V2/V3 format - nested dependency specific version match",
			content:           "{\n  \"name\": \"test-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 2,\n  \"packages\": {\n    \"\": {\n      \"name\": \"test-app\",\n      \"version\": \"1.0.0\",\n      \"dependencies\": {\n        \"lodash\": \"^4.17.21\"\n      }\n    },\n    \"node_modules/lodash\": {\n      \"version\": \"4.17.21\",\n      \"resolved\": \"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz\"\n    }\n  }\n}",
			pkgName:           "lodash",
			vulnerableVersion: "4.17.21",
			want:              true,
		},
		{
			name:              "V2/V3 format - nested dependency empty version (existence check)",
			content:           "{\n  \"name\": \"test-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 2,\n  \"packages\": {\n    \"\": {\n      \"name\": \"test-app\",\n      \"version\": \"1.0.0\",\n      \"dependencies\": {\n        \"lodash\": \"^4.17.21\"\n      }\n    },\n    \"node_modules/lodash\": {\n      \"version\": \"4.17.21\",\n      \"resolved\": \"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz\"\n    }\n  }\n}",
			pkgName:           "lodash",
			vulnerableVersion: "",
			want:              true,
		},
		{
			name:              "No match - wrong package name",
			content:           "{\n  \"name\": \"test-app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"express\": {\n      \"version\": \"4.17.1\"\n    }\n  }\n}",
			pkgName:           "react",
			vulnerableVersion: "17.0.0",
			want:              false,
		},
		{
			name:              "No match - wrong version",
			content:           "{\n  \"name\": \"test-app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"express\": {\n      \"version\": \"4.17.1\"\n    }\n  }\n}",
			pkgName:           "express",
			vulnerableVersion: "4.17.0",
			want:              false,
		},
		{
			name:              "V2/V3 format - no root package match",
			content:           "{\n  \"name\": \"test-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 2,\n  \"packages\": {\n    \"\": {\n      \"name\": \"another-app\",\n      \"version\": \"1.0.0\"\n    }\n  }\n}",
			pkgName:           "test-app",
			vulnerableVersion: "1.0.0",
			want:              false,
		},
		{
			name:              "V2/V3 format - no nested dependency match",
			content:           "{\n  \"name\": \"test-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 2,\n  \"packages\": {\n    \"\": {\n      \"name\": \"test-app\",\n      \"version\": \"1.0.0\"\n    },\n    \"node_modules/another-pkg\": {\n      \"version\": \"1.0.0\"\n    }\n  }\n}",
			pkgName:           "lodash",
			vulnerableVersion: "4.17.21",
			want:              false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkPackageLockJSON([]byte(tt.content), tt.pkgName, tt.vulnerableVersion); got != tt.want {
				t.Errorf("checkPackageLockJSON() = %v, want %v", got, tt.want)
			}
		})
	}
}
