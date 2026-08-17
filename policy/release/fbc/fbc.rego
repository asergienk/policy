#
# METADATA
# title: FBC
# description: >-
#   Checks for File-Based Catalog (FBC) images.
#

# METADATA
# title: Lifecycle data present in FBC catalog
# description: >-
#   FBC (File-Based Catalog) images must include lifecycle data for each
#   operator package. This rule verifies that a lifecycle.json file exists
#   under /configs/<package>/ for every olm.package in the catalog.
#   Packages whose name and major.minor version are listed in the
#   `lifecycle_data_exceptions` rule data key are exempt from this
#   requirement.
# custom:
#   short_name: lifecycle_data_present
#   failure_msg: >-
#     Package %q (version %q) in FBC catalog is missing lifecycle data
#     (/configs/%s/lifecycle.json not found)
#   solution: >-
#     Ensure lifecycle data is available in PLCC for this package, or add
#     the package name and its major.minor version to the
#     lifecycle_data_exceptions rule data key with a linked Jira ticket.
#   collections:
#   - redhat
#   rule_data_fields:
#   - lifecycle_data_exceptions
#   effective_on: "2026-10-01T00:00:00Z"
deny contains result if {
    some pkg_name in _fbc_package_names
    some version in _fbc_package_versions[pkg_name]
    not _lifecycle_data_excepted(pkg_name, version)
    not _has_lifecycle_data(pkg_name)
    result := metadata.result_helper(rego.metadata.chain(), [pkg_name, version, pkg_name])
}

# --- Helper: identify FBC package names from the image ---
# FBC catalogs have /configs/<package-name>/ directories.
# Each package has a catalog.json with schema "olm.package".
_fbc_package_names contains pkg_name if {
    some path, content in input.image.files
    startswith(path, "configs/")
    content.schema == "olm.package"
    pkg_name := content.name
}

# --- Helper: collect versions per package ---
# Each olm.bundle entry has a "package" field and a "name" field (which is the version).
_fbc_package_versions[pkg_name] contains version if {
    some path, content in input.image.files
    startswith(path, "configs/")
    content.schema == "olm.bundle"
    pkg_name := content.package
    version := _major_minor_version(content.name)
}

# --- Helper: check if lifecycle.json exists for a package ---
_has_lifecycle_data(pkg_name) if {
    lifecycle_path := sprintf("configs/%s/lifecycle.json", [pkg_name])
    input.image.files[lifecycle_path]
}

# --- Helper: check if package is in exception list ---
_lifecycle_data_excepted(pkg_name, version) if {
    exceptions := rule_data.get("lifecycle_data_exceptions")
    version in exceptions[pkg_name]
}

# --- Reuse the existing major.minor extractor if in same file ---
# (already defined in olm.rego — skip if adding to the same file)
# _major_minor_version(ver) := mm if {
# 	parts := split(ver, ".")
# 	count(parts) >= 2
# 	mm := concat(".", [parts[0], parts[1]])
# }
