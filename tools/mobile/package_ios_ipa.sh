#!/bin/sh
# Generic iOS device .app -> unsigned .ipa (+ .sha256 + .gate.json) packager with
# strict slice/platform verification, explicit Framework rules, and copyright separation (v2.0.1 / V07).
#
# NOTE: This tool packages and statically audits an unsigned IPA layout. It does NOT
# prove code-signing, device installation, App Store compliance, or runtime/lifecycle behavior;
# those stages are explicitly recorded as UNSIGNED / NOT_RUN in <OutputNew.ipa>.gate.json.
#
# Usage:
#   package_ios_ipa.sh <TargetName> <PathToApp.app> <OutputNew.ipa> [ProfileJsonName]
#
# Environment:
#   AP_ALLOW_LOCAL_ART=1       Allow local-game icon & launcher sprite when OutputNew.ipa
#                              filename contains "Local-Art".
#   GP_ALLOWED_FRAMEWORKS=...  Optional comma-separated list of explicitly reviewed framework
#                              names (e.g. "SDL2.framework,FFmpeg.framework") allowed under
#                              Frameworks/<Name>.framework/.
set -eu
APPROVE_RELEASE="${GP_APPROVE_RELEASE:-0}"
UNSIGNED_DISTRIBUTION="${GP_UNSIGNED_DISTRIBUTION:-0}"
RELEASE_RESULT_JSON="${GP_RELEASE_RESULT_JSON:-}"
ART_MANIFEST_JSON="${GP_ART_MANIFEST_JSON:-}"
PROJECT_ROOT_OVERRIDE="${GP_PROJECT_ROOT:-}"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --approve-release)
            APPROVE_RELEASE="1"
            RELEASE_RESULT_JSON="${2:?--approve-release requires a release result.json path}"
            shift 2
            ;;
        --unsigned-distribution)
            UNSIGNED_DISTRIBUTION="1"
            shift
            ;;
        --art-manifest)
            ART_MANIFEST_JSON="${2:?--art-manifest requires a launcher_art_manifest.json path}"
            shift 2
            ;;
        --project-root)
            PROJECT_ROOT_OVERRIDE="${2:?--project-root requires a project directory path}"
            shift 2
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "ERROR: unknown option: $1" >&2
            exit 64
            ;;
        *)
            break
            ;;
    esac
done
if [ "$APPROVE_RELEASE" = "1" ] && [ "$UNSIGNED_DISTRIBUTION" = "1" ]; then
    echo "ERROR: --approve-release and --unsigned-distribution are mutually exclusive" >&2
    exit 64
fi
[ "$#" -ge 3 ] && [ "$#" -le 4 ] || {
    echo "usage: $0 [--approve-release result.json | --unsigned-distribution] [--project-root dir] [--art-manifest path] <TargetName> /path/to/App.app /path/to/NEW.ipa [profile_json_name]" >&2
    exit 64
}
tname=$1
app=$2
product=$3
profile_json=${4:-${GP_PROFILE_JSON:-gp_profile.json}}
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

test -x "$app/$tname"

python3 - "$tname" "$app" "$product" "$profile_json" "$APPROVE_RELEASE" "$RELEASE_RESULT_JSON" "$SCRIPT_DIR" "$ART_MANIFEST_JSON" "$UNSIGNED_DISTRIBUTION" "$PROJECT_ROOT_OVERRIDE" <<'PY'
import hashlib, json, os, plistlib, re, subprocess, sys, zipfile
from pathlib import Path

RE_VTOOL_ARCH = re.compile(r"\(architecture\s+([A-Za-z0-9_]+)\)\s*:\s*$")
RE_VTOOL_PLATFORM = re.compile(r"^\s*platform\s+(\S+)(?:\s+.*)?$")
ALLOWED_IOS_DEVICE_ARCHS = {"arm64", "arm64e"}


def verify_ios_device_macho(bin_path: Path, label: str) -> list[str]:
    """Verify every slice in Mach-O `bin_path` has exact platform == 'IOS' (never IOSSIMULATOR)."""
    try:
        out = subprocess.check_output(
            ["xcrun", "vtool", "-show-build", str(bin_path)],
            text=True,
            stderr=subprocess.STDOUT,
        )
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"vtool -show-build failed for {label} ({bin_path}): {exc.output.strip()}")

    archs = []
    platforms = []
    for line in out.splitlines():
        am = RE_VTOOL_ARCH.search(line)
        if am:
            arch = am.group(1).strip().lower()
            if arch not in ALLOWED_IOS_DEVICE_ARCHS:
                raise SystemExit(
                    f"{label} contains non-device architecture slice {arch!r} (allowed: {sorted(ALLOWED_IOS_DEVICE_ARCHS)})"
                )
            archs.append(arch)
            continue
        pm = RE_VTOOL_PLATFORM.match(line)
        if pm:
            plat_token = pm.group(1).strip()
            if plat_token != "IOS":
                raise SystemExit(
                    f"{label} slice is built for platform {plat_token!r}, expected exact 'IOS' (simulator/macOS slices forbidden)"
                )
            platforms.append(plat_token)

    if not platforms:
        raise SystemExit(f"{label} has no LC_BUILD_VERSION/platform IOS metadata in vtool output")
    if archs and len(platforms) < len(archs):
        raise SystemExit(
            f"{label} has {len(archs)} architecture slice(s) ({archs}) but only {len(platforms)} verified IOS platform header(s)"
        )
    return archs or ["arm64"]


tname, app, target, profile_json = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
approve_release = sys.argv[5] == "1"
release_result_raw = sys.argv[6].strip()
script_dir = Path(sys.argv[7])
art_manifest_raw = sys.argv[8].strip()
unsigned_distribution = sys.argv[9] == "1"
project_root_override_raw = sys.argv[10].strip()
main_archs = verify_ios_device_macho(app / tname, f"Main executable {tname}")

config = plistlib.loads((app / 'Info.plist').read_bytes())
if config.get('CFBundleSupportedPlatforms') != ['iPhoneOS'] or config.get('UIDeviceFamily') != [1, 2]:
    raise SystemExit('Not a universal iPhone/iPad device build')

allowed = {'Info.plist', tname, profile_json, 'PkgInfo', 'Assets.car'}
required_files = {'Info.plist', tname, profile_json}
local_art = os.environ.get('AP_ALLOW_LOCAL_ART') == '1' and 'Local-Art' in target.name
origin = config.get('APGameIconOrigin')
if origin not in ('original', 'local-game') or (origin == 'local-game' and not local_art):
    raise SystemExit('Unreviewed app icon; set AP_ALLOW_LOCAL_ART=1 and Local-Art in output name when bundling extracted icon')

expected_bundle_sha256 = {}
project_root_cand = Path(project_root_override_raw).resolve() if project_root_override_raw else script_dir.parent.parent
art_manifest_path = Path(art_manifest_raw) if art_manifest_raw else (project_root_cand / 'config' / 'launcher_art_manifest.json')
if art_manifest_raw and not art_manifest_path.is_file():
    raise SystemExit(f'Specified --art-manifest not found: {art_manifest_path}')
if art_manifest_path.is_file():
    art_doc = json.loads(art_manifest_path.read_text(encoding='utf-8'))
    if not isinstance(art_doc, dict) or art_doc.get('schema_version') not in (1, 2):
        raise SystemExit(f'Invalid launcher_art_manifest.json schema: {art_manifest_path}')
    has_hero = bool(art_doc.get('has_hero', bool(art_doc.get('sha256'))))
    if has_hero:
        fmt = str(art_doc.get('format') or '').strip().lower()
        art_sha = str(art_doc.get('sha256') or '').strip().lower()
        art_origin = str(art_doc.get('art_origin') or 'original').strip().lower()
        ios_res = str(art_doc.get('ios_bundle_resource') or f'launcher_hero@3x.{fmt}')
        if fmt not in ('png', 'webp', 'jpg') or not re.fullmatch(r'[0-9a-f]{64}', art_sha) or ios_res != f'launcher_hero@3x.{fmt}':
            raise SystemExit(f'Invalid launcher_art_manifest.json: {art_manifest_path}')
        if art_origin not in ('original', 'local-game') or (art_origin == 'local-game' and not local_art):
            raise SystemExit('Hero visual has art_origin=local-game; set AP_ALLOW_LOCAL_ART=1 and Local-Art in output name')
        allowed.add(ios_res)
        required_files.add(ios_res)
        expected_bundle_sha256[ios_res] = art_sha
elif not art_manifest_raw and (project_root_cand / 'ports' / 'ios' / 'Resources').is_dir():
    staged_heroes = list((project_root_cand / 'ports' / 'ios' / 'Resources').glob('launcher_hero@3x.*'))
    if staged_heroes:
        raise SystemExit(
            f'Staged hero resource exists ({staged_heroes[0].name}) without config/launcher_art_manifest.json; '
            f'run tools/mobile/prepare_launcher_assets.py instead of deleting manifest'
        )

required_icon_families = []
for key in ('CFBundleIcons', 'CFBundleIcons~ipad'):
    icon = config.get(key, {}).get('CFBundlePrimaryIcon', {})
    if icon.get('CFBundleIconName') != 'AppIcon':
        raise SystemExit('Missing AppIcon configuration for ' + key)
    for base in icon.get('CFBundleIconFiles', []):
        if base not in ('AppIcon60x60', 'AppIcon76x76', 'AppIcon83.5x83.5'):
            raise SystemExit('Unexpected icon filename: ' + base)
        variants = {base + s for s in ('.png', '@2x.png', '@2x~ipad.png', '@3x.png', '~ipad.png')}
        allowed.update(variants)
        required_icon_families.append((base, variants))

if local_art:
    allowed.add('ap_launcher_sprite.webp')
    allowed.add('ap_launcher_sprite.png')

raw_fw = os.environ.get('GP_ALLOWED_FRAMEWORKS', '').strip()
allowed_frameworks = {
    fw.strip() for fw in raw_fw.split(',') if fw.strip() and fw.strip().endswith('.framework')
}
if raw_fw and len(allowed_frameworks) != len([fw for fw in raw_fw.split(',') if fw.strip()]):
    raise SystemExit('GP_ALLOWED_FRAMEWORKS entries must end with .framework')

forbidden_exts = (
    '.npa', '.ngs', '.npf', '.pac', '.xp3', '.arc', '.pfs', '.cpk',
    '.exe', '.dll', '.wmv', '.mpg', '.mpeg', '.avi', '.ogg', '.wav',
    '.ttf', '.otf', '.dat', '.zip', '.pak',
)

files = sorted(p for p in app.rglob('*') if p.is_file() or p.is_symlink())
verified_frameworks = {}
seen_top_level = set()
for p in files:
    r = p.relative_to(app)
    if p.is_symlink():
        raise SystemExit('Symlink forbidden inside iOS bundle: ' + str(r))
    if p.name.lower().endswith(forbidden_exts):
        raise SystemExit('Original copyrighted asset must not enter IPA: ' + str(r))
    if len(r.parts) == 1 and r.name in allowed:
        seen_top_level.add(r.name)
        if r.name in expected_bundle_sha256:
            got_sha = hashlib.sha256(p.read_bytes()).hexdigest().lower()
            if got_sha != expected_bundle_sha256[r.name]:
                raise SystemExit(
                    f'Hero bundle resource SHA-256 mismatch for {r.name}: got {got_sha}, expected {expected_bundle_sha256[r.name]}'
                )
        continue
    if len(r.parts) == 2 and r.parts[0] == '_CodeSignature' and r.parts[1] == 'CodeResources':
        continue
    if len(r.parts) == 3 and r.parts[0] == 'Frameworks' and r.parts[1] in allowed_frameworks:
        fw_dir_name = r.parts[1]
        fw_bin_name = fw_dir_name[:-len('.framework')]
        if r.parts[2] in ('Info.plist', fw_bin_name):
            if r.parts[2] == fw_bin_name:
                fw_archs = verify_ios_device_macho(p, f"Framework binary {r}")
                verified_frameworks[fw_dir_name] = fw_archs
            continue
    raise SystemExit('Unreviewed bundle file: ' + str(r))

missing_req = sorted(required_files - seen_top_level)
if missing_req:
    raise SystemExit(f'Missing required iOS bundle resource(s): {missing_req}')

# Verify mandatory profile JSON parses cleanly with required schema (T08.3 / R09)
prof_path = app / profile_json
try:
    def _reject_const(tok):
        raise ValueError(f'non-finite JSON constant {tok}')
    def _reject_dups(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError(f'duplicate key {k}')
            d[k] = v
        return d
    prof_doc = json.loads(prof_path.read_text(encoding='utf-8'), parse_constant=_reject_const, object_pairs_hook=_reject_dups)
except Exception as exc:
    raise SystemExit(f'Malformed required iOS bundle profile {profile_json}: {exc}')
if (
    not isinstance(prof_doc, dict)
    or not isinstance(prof_doc.get('profile_id'), str)
    or not prof_doc['profile_id'].strip()
    or not isinstance(prof_doc.get('files'), list)
):
    raise SystemExit(f'Invalid iOS bundle profile {profile_json}: requires non-empty string profile_id and files[] list')

if required_icon_families and 'Assets.car' not in seen_top_level:
    for base, variants in required_icon_families:
        present_icons = sorted(variants & seen_top_level)
        if not present_icons:
            raise SystemExit(f'Missing required AppIcon PNG in bundle for Info.plist CFBundleIconFiles entry: {base}')
        for ic_name in present_icons:
            hdr = (app / ic_name).read_bytes()[:8]
            if hdr != b'\x89PNG\r\n\x1a\n':
                raise SystemExit(f'Invalid PNG header in bundled AppIcon: {ic_name}')

missing_fw = sorted(allowed_frameworks - set(verified_frameworks.keys()))
if missing_fw:
    raise SystemExit(f'Declared GP_ALLOWED_FRAMEWORKS missing valid iOS binary: {missing_fw}')

target.parent.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(target, 'x', compression=zipfile.ZIP_DEFLATED) as z:
    for p in files:
        z.write(p, f'Payload/{tname}.app/' + p.relative_to(app).as_posix())

ipa_sha = hashlib.sha256(target.read_bytes()).hexdigest()
gate_report = {
    'schema_version': 3,
    'verification_scope': 'unsigned_ipa_layout_and_asset_allowlist_only',
    'distribution_stage': 'internal_test_candidate',
    'release_approved': False,
    'target_name': tname,
    'ipa': str(target.resolve()),
    'size_bytes': target.stat().st_size,
    'sha256': ipa_sha,
    'bundle_version': config.get('CFBundleShortVersionString'),
    'build_number': config.get('CFBundleVersion'),
    'verified_main_archs': main_archs,
    'allowed_frameworks': sorted(verified_frameworks.keys()),
    'verified_framework_archs': verified_frameworks,
    'stages': {
        'build': 'PASS',
        'package': 'PASS',
        'signature': 'UNSIGNED',
        'install': 'NOT_RUN',
        'runtime': 'NOT_RUN',
        'lifecycle': 'NOT_RUN',
    },
    'release_ready': False,
}
audit_dir = script_dir.parent / 'audit'
if str(audit_dir) not in sys.path:
    sys.path.insert(0, str(audit_dir))
import build_identity  # type: ignore

if approve_release:
    if not release_result_raw:
        target.unlink(missing_ok=True)
        raise SystemExit('FAIL: --approve-release requires a completed iOS device release result.json')
    res_path = Path(release_result_raw)
    if not res_path.is_file():
        target.unlink(missing_ok=True)
        raise SystemExit(f'FAIL: release result.json not found: {res_path}')

    res_doc = json.loads(res_path.read_text(encoding='utf-8'))
    plat = str(res_doc.get('platform') or '')
    if not plat.lower().startswith('ios-'):
        target.unlink(missing_ok=True)
        raise SystemExit(f'FAIL: --approve-release requires iOS target platform in result.json, got {plat!r}')

    has_proj = (project_root_cand / 'game.toml').is_file() or (project_root_cand / 'config' / 'project.json').is_file()
    elig = build_identity.evaluate_formal_release_eligibility(
        artifact_path=target.resolve(),
        result_json_path=res_path.resolve(),
        expected_platform=plat,
        game_toml_path=(project_root_cand / 'game.toml') if (project_root_cand / 'game.toml').is_file() else None,
        project_root=project_root_cand if has_proj else None,
    )
    if not elig.get('release_approved'):
        target.unlink(missing_ok=True)
        raise SystemExit(
            f"FAIL: IPA formal release approval rejected [stage={elig.get('distribution_stage')}]: "
            + '; '.join(elig.get('errors') or ['unapproved'])
        )
    gate_report['verification_scope'] = elig['verification_scope']
    gate_report['distribution_stage'] = elig['distribution_stage']
    gate_report['release_approved'] = True
    gate_report['release_ready'] = True
    gate_report['approved_run_id'] = elig.get('run_id')
    gate_report['signature_verification_status'] = elig.get('signature_verification_status')
    gate_report['signature_tier'] = elig.get('signature_tier')
    gate_report['codesign_tool_verified'] = elig.get('codesign_tool_verified')
    gate_report['macho_unsigned_invariant_sha256'] = elig.get('macho_unsigned_invariant_sha256')
    gate_report['stages'].update({
        'signature': elig.get('signature_verification_status') or 'CODESIGN_TOOL_VERIFIED',
        'install': 'PASS',
        'runtime': 'PASS',
        'lifecycle': 'PASS',
    })
else:
    ipa_insp = build_identity.inspect_target_binary_artifact(target.resolve(), 'ios-arm64')
    if ipa_insp.get('valid'):
        if build_identity._is_explicitly_invalid_ios_signature(ipa_insp):
            target.unlink(missing_ok=True)
            raise SystemExit(
                f"FAIL: packaged IPA carries an invalid or rejected LC_CODE_SIGNATURE "
                f"({ipa_insp.get('signature_verification_status')}: {ipa_insp.get('signature_detail')})"
            )
        if unsigned_distribution and ipa_insp.get('has_code_signature') is True:
            target.unlink(missing_ok=True)
            raise SystemExit(
                f"FAIL: --unsigned-distribution requires an unsigned .app bundle "
                f"(got signature_verification_status={ipa_insp.get('signature_verification_status')!r})"
            )
        gate_report['signature_verification_status'] = ipa_insp.get('signature_verification_status')
        gate_report['signature_tier'] = ipa_insp.get('signature_tier')
        gate_report['codesign_tool_verified'] = ipa_insp.get('codesign_tool_verified')
        gate_report['macho_unsigned_invariant_sha256'] = ipa_insp.get('macho_unsigned_invariant_sha256')
        gate_report['stages']['signature'] = ipa_insp.get('signature_verification_status') or 'UNSIGNED'
    if unsigned_distribution:
        gate_report['verification_scope'] = 'unsigned_ipa_for_user_self_signing_only'
        gate_report['distribution_stage'] = 'unsigned_pending_user_signature'
        gate_report['requires_user_codesign_before_device_install'] = True
        gate_report['release_approved'] = False
        gate_report['release_ready'] = False

Path(str(target) + '.gate.json').write_text(
    json.dumps(gate_report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8'
)
if approve_release:
    print('Approved formal iOS IPA release:', target)
elif unsigned_distribution:
    print('Packaged unsigned user-self-signing candidate IPA (signature=UNSIGNED, device install/runtime NOT_RUN):', target)
else:
    print('Packaged unsigned internal-candidate IPA (device install/runtime NOT_RUN):', target)
PY

(cd "$(dirname "$product")" && shasum -a 256 "${product##*/}" > "${product##*/}.sha256")
