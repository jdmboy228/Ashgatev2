//go:build windows

package killswitch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Fixed WFP provider and sublayer identities owned by Ashgate.
//
// Request the highest sublayer priority. BFE can return a different weight
// (e.g. 0xffeb on Windows Server). It orders sublayers, not the filters within
// Ashgate's sublayer. Validate ownership and persistence, and always check
// the exact 64-bit filter weights for emergency, permit and standby rules.
var (
	// AshgateProviderGUID identifies Ashgate as a WFP provider.
	// {9A7E4B21-6C3D-4F18-A2B5-8E1D4C7F9031}
	AshgateProviderGUID = windows.GUID{
		Data1: 0x9a7e4b21,
		Data2: 0x6c3d,
		Data3: 0x4f18,
		Data4: [8]byte{0xa2, 0xb5, 0x8e, 0x1d, 0x4c, 0x7f, 0x90, 0x31},
	}

	// AshgateSubLayerGUID identifies Ashgate's kill-switch WFP sublayer.
	// {B4F2C819-3A5E-4D72-9C14-6E8A2F5B1D42}
	AshgateSubLayerGUID = windows.GUID{
		Data1: 0xb4f2c819,
		Data2: 0x3a5e,
		Data3: 0x4d72,
		Data4: [8]byte{0x9c, 0x14, 0x6e, 0x8a, 0x2f, 0x5b, 0x1d, 0x42},
	}
)

const (
	wfpProviderName = "Ashgate"
	wfpSubLayerName = "Ashgate Kill Switch"
)

// Standard WFP layer and condition GUIDs (from fwpmu.h / fwpmtypes.h).
var (
	// FWPM_LAYER_ALE_AUTH_CONNECT_V4 {c38d57d1-05a7-4c33-904f-7fbceee60e82}
	fwpmLayerALEAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	// FWPM_LAYER_ALE_AUTH_CONNECT_V6 {4a72393b-319f-44bc-84c3-ba54dcb3b6b4}
	fwpmLayerALEAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	// FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 {e1cd9fe7-f4b5-4273-96c0-592e487b8650}
	fwpmLayerALEAuthRecvAcceptV4 = windows.GUID{
		Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273,
		Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50},
	}
	// FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 {a3b42c97-9f04-4672-b87e-cee9c483257f}
	fwpmLayerALEAuthRecvAcceptV6 = windows.GUID{
		Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672,
		Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f},
	}

	// FWPM_CONDITION_ALE_APP_ID {d78e1e87-8644-4ea5-9437-d809ecefc971}
	fwpmConditionALEAppID = windows.GUID{
		Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
	// FWPM_CONDITION_FLAGS {632ce23b-5167-435c-86d7-e903684aa80c}
	fwpmConditionFlags = windows.GUID{
		Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c,
		Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c},
	}

	wfpBlockLayers = []windows.GUID{
		fwpmLayerALEAuthConnectV4,
		fwpmLayerALEAuthConnectV6,
		fwpmLayerALEAuthRecvAcceptV4,
		fwpmLayerALEAuthRecvAcceptV6,
	}
)

// WFP constants (fwptypes.h / fwpmtypes.h / winerror.h).
const (
	rpcCAuthNDefault = 0xFFFFFFFF

	fwpmSessionFlagDynamic = 0x00000001

	fwpmProviderFlagPersistent = 0x00000001
	fwpmSubLayerFlagPersistent = 0x00000001

	fwpmFilterFlagNone             = 0x00000000
	fwpmFilterFlagPersistent       = 0x00000001
	fwpmFilterFlagBoottime         = 0x00000002
	fwpmFilterFlagClearActionRight = 0x00000008
	fwpmFilterFlagDisabled         = 0x00000020

	fwpActionFlagTerminating = 0x00001000
	fwpActionBlock           = 0x00000001 | fwpActionFlagTerminating
	fwpActionPermit          = 0x00000002 | fwpActionFlagTerminating

	fwpMatchEqual        = 0
	fwpMatchFlagsNoneSet = 8

	fwpUint32       = 3
	fwpUint64       = 4
	fwpByteBlobType = 12

	fwpConditionFlagIsLoopback = 0x00000001

	fwpFilterEnumFullyContained = 0

	// WFP HRESULT / Win32 error codes returned by Fwpm* APIs.
	fwpEFilterNotFound           syscall.Errno = 0x80320003
	fwpEProviderNotFound         syscall.Errno = 0x80320005
	fwpESubLayerNotFound         syscall.Errno = 0x80320007
	fwpEAlreadyExists            syscall.Errno = 0x80320009
	fwpEInUse                    syscall.Errno = 0x8032000A
	fwpEDynamicSessionInProgress syscall.Errno = 0x8032000B
	fwpEWrongSession             syscall.Errno = 0x8032000C
	fwpESessionAborted           syscall.Errno = 0x80320010
	fwpEDuplicateCondition       syscall.Errno = 0x8032002A

	wfpMaxSubLayerWeight   uint16 = 0xFFFF
	wfpMaxFilterWeight     uint64 = ^uint64(0)     // emergency / normal / transfer hard block
	wfpPermitFilterWeight  uint64 = ^uint64(0) - 1 // dynamic soft permit (main process only)
	wfpStandbyFilterWeight uint64 = ^uint64(0) - 2 // pre-armed standby persistent hard block

	// wfpMaxAppsPerFilter caps how many consecutive FWPM_CONDITION_ALE_APP_ID
	// OR-conditions are packed into one persistent ALE block filter.
	//
	// Starting in Windows 7 / Server 2008 R2 (Ashgate requires Windows 10+),
	// WFP evaluates consecutive conditions sharing the same fieldKey with OR
	// semantics (FWPS_FILTER_FLAG_OR_CONDITIONS), AND-ed with distinct fields
	// (FWPM_CONDITION_FLAGS loopback exclusion). Grouping typical rule sets
	// (24+ apps) into 1 persistent filter per ALE layer (4 filters total)
	// cuts FwpmTransactionCommit0 persistent registry writes by an order of
	// magnitude while keeping filter size and classification cost bounded for
	// large target lists.
	wfpMaxAppsPerFilter = 64

	wfpProviderPathsHeader = "ashgate-paths-v1\n"
)

// WFP C struct layouts for 64-bit Windows (amd64 / arm64).
// Verified against fwpmtypes.h by wfp_types_windows_test.go.

type fwpByteBlob struct {
	size uint32
	data *byte
}

type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpValue0 struct {
	typ   uint32
	value uintptr
}

type fwpmAction0 struct {
	typ        uint32
	filterType windows.GUID
}

type fwpmFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	conditionValue fwpValue0
}

type fwpmSession0 struct {
	sessionKey           windows.GUID
	displayData          fwpmDisplayData0
	flags                uint32
	txnWaitTimeoutInMSec uint32
	processID            uint32
	sid                  *byte
	username             *uint16
	kernelMode           int32
}

type fwpmProvider0 struct {
	providerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerData fwpByteBlob
	serviceName  *uint16
}

type fwpmSubLayer0 struct {
	subLayerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerKey  *windows.GUID
	providerData fwpByteBlob
	weight       uint16
}

type fwpmFilter0 struct {
	filterKey           windows.GUID
	displayData         fwpmDisplayData0
	flags               uint32
	providerKey         *windows.GUID
	providerData        fwpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              fwpValue0
	numFilterConditions uint32
	filterCondition     *fwpmFilterCondition0
	action              fwpmAction0
	_padAction          [4]byte // C union after FWPM_ACTION0 contains UINT64 rawContext (8-byte aligned)
	providerContextKey  windows.GUID
	reserved            *windows.GUID
	filterID            uint64
	effectiveWeight     fwpValue0
}

type fwpmFilterEnumTemplate0 struct {
	providerKey             *windows.GUID
	layerKey                windows.GUID
	enumType                uint32
	flags                   uint32
	providerContextTemplate uintptr
	numFilterConditions     uint32
	filterCondition         *fwpmFilterCondition0
	actionMask              uint32
	calloutKey              *windows.GUID
}

var (
	modFwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	procFwpmEngineOpen0              = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0             = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0        = modFwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0       = modFwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0        = modFwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0             = modFwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderGetByKey0        = modFwpuclnt.NewProc("FwpmProviderGetByKey0")
	procFwpmProviderDeleteByKey0     = modFwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerAdd0             = modFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerGetByKey0        = modFwpuclnt.NewProc("FwpmSubLayerGetByKey0")
	procFwpmSubLayerDeleteByKey0     = modFwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0               = modFwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById0        = modFwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterCreateEnumHandle0  = modFwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0              = modFwpuclnt.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnumHandle0 = modFwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procFwpmGetAppIdFromFileName0    = modFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0              = modFwpuclnt.NewProc("FwpmFreeMemory0")
)

func wfpErr(op string, r1 uintptr) error {
	if r1 == 0 {
		return nil
	}
	return fmt.Errorf("wfp %s (0x%08x): %w", op, uint32(r1), syscall.Errno(r1))
}

func fwpmEngineOpen0() (uintptr, error) {
	var engine uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(
		0, // local machine
		uintptr(rpcCAuthNDefault),
		0,
		0, // non-dynamic session: persistent objects survive process exit & reboot
		uintptr(unsafe.Pointer(&engine)),
	)
	if r1 != 0 {
		return 0, wfpErr("FwpmEngineOpen0", r1)
	}
	return engine, nil
}

func fwpmEngineOpenDynamic0() (uintptr, error) {
	name16, err := windows.UTF16PtrFromString("Ashgate Kill Switch Dynamic Permit")
	if err != nil {
		return 0, err
	}
	desc16, err := windows.UTF16PtrFromString("Process-scoped dynamic soft permits active while Ashgate capture runs")
	if err != nil {
		return 0, err
	}
	sess := fwpmSession0{
		displayData: fwpmDisplayData0{name: name16, description: desc16},
		flags:       fwpmSessionFlagDynamic,
	}
	var engine uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(
		0, // local machine
		uintptr(rpcCAuthNDefault),
		0,
		uintptr(unsafe.Pointer(&sess)),
		uintptr(unsafe.Pointer(&engine)),
	)
	runtime.KeepAlive(name16)
	runtime.KeepAlive(desc16)
	runtime.KeepAlive(&sess)
	if r1 != 0 {
		return 0, wfpErr("FwpmEngineOpen0(dynamic)", r1)
	}
	return engine, nil
}

func fwpmEngineClose0(engine uintptr) {
	if engine != 0 {
		_, _, _ = procFwpmEngineClose0.Call(engine)
	}
}

func fwpmTransactionBegin0(engine uintptr) error {
	r1, _, _ := procFwpmTransactionBegin0.Call(engine, 0)
	return wfpErr("FwpmTransactionBegin0", r1)
}

func fwpmTransactionCommit0(engine uintptr) error {
	r1, _, _ := procFwpmTransactionCommit0.Call(engine)
	return wfpErr("FwpmTransactionCommit0", r1)
}

func fwpmTransactionAbort0(engine uintptr) {
	_, _, _ = procFwpmTransactionAbort0.Call(engine)
}

func fwpmFreeMemory0(p unsafe.Pointer) {
	_, _, _ = procFwpmFreeMemory0.Call(uintptr(p))
}

func fwpmProviderAdd0(engine uintptr, p *fwpmProvider0) error {
	r1, _, _ := procFwpmProviderAdd0.Call(engine, uintptr(unsafe.Pointer(p)), 0)
	return wfpErr("FwpmProviderAdd0", r1)
}

func fwpmProviderGetByKey0(engine uintptr, key *windows.GUID) (bool, error) {
	var p *fwpmProvider0
	r1, _, _ := procFwpmProviderGetByKey0.Call(engine, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&p)))
	if p != nil {
		fwpmFreeMemory0(unsafe.Pointer(&p))
	}
	if r1 == 0 {
		return true, nil
	}
	if syscall.Errno(r1) == fwpEProviderNotFound {
		return false, nil
	}
	return false, wfpErr("FwpmProviderGetByKey0", r1)
}

func fwpmProviderDeleteByKey0(engine uintptr, key *windows.GUID) error {
	r1, _, _ := procFwpmProviderDeleteByKey0.Call(engine, uintptr(unsafe.Pointer(key)))
	if r1 == 0 || syscall.Errno(r1) == fwpEProviderNotFound {
		return nil
	}
	return wfpErr("FwpmProviderDeleteByKey0", r1)
}

func fwpmSubLayerAdd0(engine uintptr, sl *fwpmSubLayer0) error {
	r1, _, _ := procFwpmSubLayerAdd0.Call(engine, uintptr(unsafe.Pointer(sl)), 0)
	return wfpErr("FwpmSubLayerAdd0", r1)
}

func ownedSubLayer(sl *fwpmSubLayer0) bool {
	return sl != nil && sl.subLayerKey == AshgateSubLayerGUID &&
		sl.providerKey != nil && *sl.providerKey == AshgateProviderGUID
}

func fwpmSubLayerGetSpec0(engine uintptr, key *windows.GUID) (exists, persistent bool, weight uint16, err error) {
	var sl *fwpmSubLayer0
	r1, _, _ := procFwpmSubLayerGetByKey0.Call(engine, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&sl)))
	if sl != nil {
		defer fwpmFreeMemory0(unsafe.Pointer(&sl))
	}
	if r1 == 0 {
		if !ownedSubLayer(sl) {
			return false, false, 0, errors.New("wfp: unexpected kill switch sublayer owner")
		}
		return true, sl.flags&fwpmSubLayerFlagPersistent != 0, sl.weight, nil
	}
	if syscall.Errno(r1) == fwpESubLayerNotFound {
		return false, false, 0, nil
	}
	return false, false, 0, wfpErr("FwpmSubLayerGetByKey0", r1)
}

func fwpmSubLayerDeleteByKey0(engine uintptr, key *windows.GUID) error {
	r1, _, _ := procFwpmSubLayerDeleteByKey0.Call(engine, uintptr(unsafe.Pointer(key)))
	if r1 == 0 || syscall.Errno(r1) == fwpESubLayerNotFound {
		return nil
	}
	return wfpErr("FwpmSubLayerDeleteByKey0", r1)
}

func fwpmFilterAdd0(engine uintptr, f *fwpmFilter0) (uint64, error) {
	var id uint64
	r1, _, _ := procFwpmFilterAdd0.Call(engine, uintptr(unsafe.Pointer(f)), 0, uintptr(unsafe.Pointer(&id)))
	if r1 != 0 {
		return 0, wfpErr("FwpmFilterAdd0", r1)
	}
	return id, nil
}

func fwpmFilterDeleteById0(engine uintptr, id uint64) error {
	r1, _, _ := procFwpmFilterDeleteById0.Call(engine, uintptr(id))
	if r1 == 0 || syscall.Errno(r1) == fwpEFilterNotFound {
		return nil
	}
	return wfpErr("FwpmFilterDeleteById0", r1)
}

// appIDFromPath converts a Windows drive path (e.g. C:\Program Files\App\app.exe)
// into a WFP ALE_APP_ID byte blob (lowercase UTF-16LE NUL-terminated NT device
// path). Uses FwpmGetAppIdFromFileName0 first; when the file does not exist on
// disk yet, falls back to QueryDosDeviceW so an uninstalled or updating program
// is still proactively blocked without failing the entire WFP transaction.
func appIDFromPath(path string) ([]byte, error) {
	if path == GlobalTarget {
		return []byte(GlobalTarget), nil
	}
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var blob *fwpByteBlob
	r1, _, _ := procFwpmGetAppIdFromFileName0.Call(
		uintptr(unsafe.Pointer(p16)),
		uintptr(unsafe.Pointer(&blob)),
	)
	if r1 == 0 && blob != nil {
		defer fwpmFreeMemory0(unsafe.Pointer(&blob))
		out := make([]byte, blob.size)
		if blob.size > 0 && blob.data != nil {
			copy(out, unsafe.Slice(blob.data, blob.size))
		}
		return out, nil
	}
	errno := syscall.Errno(r1)
	if errno == windows.ERROR_FILE_NOT_FOUND || errno == windows.ERROR_PATH_NOT_FOUND {
		if fb, ferr := appIDFromPathFallback(path); ferr == nil {
			return fb, nil
		}
		return nil, errPathMissing
	}
	return nil, wfpErr("FwpmGetAppIdFromFileName0", r1)
}

var errPathMissing = errors.New("wfp: executable path does not exist")

// appIDFromPathFallback translates "X:\dir\app.exe" to WFP's NT device path
// blob using QueryDosDeviceW when the file itself is absent on disk.
func appIDFromPathFallback(path string) ([]byte, error) {
	if len(path) < 3 || path[1] != ':' || path[2] != '\\' {
		return nil, errPathMissing
	}
	drive, err := windows.UTF16PtrFromString(path[:2])
	if err != nil {
		return nil, err
	}
	buf := make([]uint16, 1024)
	n, err := windows.QueryDosDevice(drive, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		return nil, errPathMissing
	}
	dev := windows.UTF16ToString(buf[:n])
	if dev == "" {
		return nil, errPathMissing
	}
	return encodeAppIDUTF16(dev + path[2:]), nil
}

// encodeAppIDUTF16 encodes an NT device path as a lowercase UTF-16LE
// NUL-terminated byte slice, matching the exact format of FwpmGetAppIdFromFileName0.
func encodeAppIDUTF16(ntPath string) []byte {
	u := utf16.Encode([]rune(strings.ToLower(ntPath)))
	u = append(u, 0)
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:], v)
	}
	return out
}

// decodeAppIDUTF16 decodes a UTF-16LE NUL-terminated ALE_APP_ID byte blob into
// a readable NT device path for diagnostic fallback when providerData is absent.
func decodeAppIDUTF16(blob []byte) string {
	if len(blob) < 2 {
		return ""
	}
	n := len(blob) / 2
	u := make([]uint16, n)
	for i := range n {
		u[i] = binary.LittleEndian.Uint16(blob[i*2:])
	}
	return windows.UTF16ToString(u)
}

type appTarget struct {
	path  string
	appID []byte
}

// prepareAppTargetChunks deduplicates targets by raw ALE_APP_ID bytes, sorts
// them deterministically by ALE_APP_ID, and partitions them into bounded chunks
// for multi-AppID OR filters.
func prepareAppTargetChunks(targets []appTarget, maxPerFilter int) [][]appTarget {
	if len(targets) == 0 {
		return nil
	}
	if maxPerFilter <= 0 {
		maxPerFilter = wfpMaxAppsPerFilter
	}
	seen := make(map[string]struct{}, len(targets))
	unique := make([]appTarget, 0, len(targets))
	for _, t := range targets {
		// A machine-wide filter already covers every application. Never mix
		// its synthetic identity with real ALE_APP_ID conditions.
		if t.path == GlobalTarget {
			var scopes [][]appTarget
			for key := range globalScopes {
				name := GlobalTarget + key
				scopes = append(scopes, []appTarget{{path: name, appID: []byte(name)}})
			}
			return scopes
		}
		if len(t.appID) == 0 {
			continue
		}
		k := string(t.appID)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		unique = append(unique, t)
	}
	if len(unique) == 0 {
		return nil
	}
	slices.SortFunc(unique, func(a, b appTarget) int {
		return bytes.Compare(a.appID, b.appID)
	})
	chunks := make([][]appTarget, 0, (len(unique)+maxPerFilter-1)/maxPerFilter)
	for i := 0; i < len(unique); i += maxPerFilter {
		end := min(i+maxPerFilter, len(unique))
		chunks = append(chunks, unique[i:end])
	}
	return chunks
}

// canonicalAppIDSet returns an order-independent, length-prefixed canonical key
// for a set of ALE_APP_ID byte blobs so existing single- or multi-AppID filters
// can be matched and reused without write churn.
func canonicalAppIDSet(appIDs [][]byte) string {
	if len(appIDs) == 0 {
		return ""
	}
	sorted := appIDs
	if !slices.IsSortedFunc(appIDs, bytes.Compare) {
		sorted = slices.Clone(appIDs)
		slices.SortFunc(sorted, bytes.Compare)
	}
	var total int
	for _, id := range sorted {
		total += 4 + len(id)
	}
	var buf strings.Builder
	buf.Grow(total)
	var lenBuf [4]byte
	for _, id := range sorted {
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(id)))
		buf.Write(lenBuf[:])
		buf.Write(id)
	}
	return buf.String()
}

func canonicalTargetsKey(targets []appTarget) string {
	ids := make([][]byte, len(targets))
	for i, t := range targets {
		ids[i] = t.appID
	}
	return canonicalAppIDSet(ids)
}

// encodeProviderPaths packs the original Windows paths for a multi-AppID filter
// into FWPM_FILTER0.providerData in the same sorted-by-AppID order as the
// filter conditions so InspectWFP can report each covered program path.
// Single-app filters keep providerData empty (their path lives in description).
func encodeProviderPaths(targets []appTarget) []byte {
	if len(targets) <= 1 {
		return nil
	}
	var b strings.Builder
	b.WriteString(wfpProviderPathsHeader)
	for i, t := range targets {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(t.path)
	}
	return []byte(b.String())
}

func decodeProviderPaths(data []byte) []string {
	if !bytes.HasPrefix(data, []byte(wfpProviderPathsHeader)) {
		return nil
	}
	rest := string(data[len(wfpProviderPathsHeader):])
	if rest == "" {
		return nil
	}
	return strings.Split(rest, "\n")
}

type wfpFilterEntry struct {
	id                  uint64
	providerKey         windows.GUID
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	flags               uint32
	action              uint32
	weightType          uint32
	weightVal           uint64
	effectiveWeightType uint32
	effectiveWeightVal  uint64
	appIDs              [][]byte
	programs            []string
	hasLoopback         bool
	validConditions     bool
	description         string
}

type wfpFilterKey struct {
	layer  windows.GUID
	appIDs string // canonicalAppIDSet of ALE_APP_ID blobs
}

type wfpDesiredFilter struct {
	layer   windows.GUID
	targets []appTarget
	key     wfpFilterKey
}

func buildDesiredFilters(chunks [][]appTarget) (map[wfpFilterKey]struct{}, []wfpDesiredFilter) {
	wantKeys := make(map[wfpFilterKey]struct{}, len(chunks)*len(wfpBlockLayers))
	desired := make([]wfpDesiredFilter, 0, len(chunks)*len(wfpBlockLayers))
	for _, chunk := range chunks {
		ck := canonicalTargetsKey(chunk)
		for _, layer := range wfpBlockLayers {
			if scope, ok := globalScopes[strings.TrimPrefix(chunk[0].path, GlobalTarget)]; ok {
				if layer != fwpmLayerALEAuthConnectV4 && layer != fwpmLayerALEAuthConnectV6 {
					continue
				}
				if scope.port == 0 && scope.lo.Is4() != (layer == fwpmLayerALEAuthConnectV4) {
					continue
				}
			}
			k := wfpFilterKey{layer: layer, appIDs: ck}
			wantKeys[k] = struct{}{}
			desired = append(desired, wfpDesiredFilter{layer: layer, targets: chunk, key: k})
		}
	}
	return wantKeys, desired
}

// planWFPSync computes which desired max-weight persistent hard-block filters
// must be added and which existing persistent filters must be deleted, reusing
// every existing filter that already matches the exact max-weight spec and
// desired AppID set. Non-persistent (dynamic) filters are never added to
// toDelete because a non-dynamic session cannot delete dynamic filters owned
// by another session (FWP_E_WRONG_SESSION).
func planWFPSync(existing []wfpFilterEntry, chunks [][]appTarget) (toAdd []wfpDesiredFilter, toDelete []uint64, reused int) {
	wantKeys, desired := buildDesiredFilters(chunks)

	present := make(map[wfpFilterKey]bool, len(existing))
	for _, f := range existing {
		if f.isDynamic() {
			continue
		}
		if f.matchesSpec() {
			k := wfpFilterKey{layer: f.layerKey, appIDs: canonicalAppIDSet(f.appIDs)}
			if !present[k] {
				if _, wanted := wantKeys[k]; wanted {
					present[k] = true
					continue
				}
			}
		}
		toDelete = append(toDelete, f.id)
	}

	for _, d := range desired {
		if present[d.key] {
			continue
		}
		present[d.key] = true
		toAdd = append(toAdd, d)
	}
	reused = len(wantKeys) - len(toAdd)
	return toAdd, toDelete, reused
}

// planProviderWFPSync runs planWFPSync for a specific WFP provider.
// Transfer protection is strictly additive until FinishTransfer clears
// transferProvider, so existing transfer filters are never deleted here.
func planProviderWFPSync(provider windows.GUID, existing []wfpFilterEntry, chunks [][]appTarget) (toAdd []wfpDesiredFilter, toDelete []uint64, reused int) {
	toAdd, toDelete, reused = planWFPSync(existing, chunks)
	if provider == transferProvider {
		toDelete = nil
	}
	return toAdd, toDelete, reused
}

// planStandbyWFPSync plans persistent standby hard-block filters (weight max-2)
// for live capture. It reuses valid standby filters matching desired chunks,
// schedules replacement of emergency (max-weight), stale, duplicate, or
// malformed persistent filters, and never touches dynamic filters.
func planStandbyWFPSync(existing []wfpFilterEntry, chunks [][]appTarget) (toAdd []wfpDesiredFilter, toDelete []uint64, reused int) {
	wantKeys, desired := buildDesiredFilters(chunks)

	present := make(map[wfpFilterKey]bool, len(existing))
	for _, f := range existing {
		if f.isDynamic() {
			continue
		}
		if f.matchesStandbySpec() {
			k := wfpFilterKey{layer: f.layerKey, appIDs: canonicalAppIDSet(f.appIDs)}
			if !present[k] {
				if _, wanted := wantKeys[k]; wanted {
					present[k] = true
					continue
				}
			}
		}
		toDelete = append(toDelete, f.id)
	}

	for _, d := range desired {
		if present[d.key] {
			continue
		}
		present[d.key] = true
		toAdd = append(toAdd, d)
	}
	reused = len(wantKeys) - len(toAdd)
	return toAdd, toDelete, reused
}

// planDynamicPermitSync plans dynamic soft-permit filters (weight max-1) owned
// by the current process's dynamic session. Only filters whose IDs are in
// ownedIDs are eligible for reuse or deletion so foreign dynamic filters (e.g.
// from a dying predecessor during RPC rundown) are never relied upon or passed
// to FwpmFilterDeleteById0.
func planDynamicPermitSync(existing []wfpFilterEntry, ownedIDs map[uint64]struct{}, chunks [][]appTarget) (toAdd []wfpDesiredFilter, staleOwnedIDs []uint64, reused int) {
	wantKeys, desired := buildDesiredFilters(chunks)

	present := make(map[wfpFilterKey]bool, len(existing))
	for _, f := range existing {
		if !f.isDynamic() {
			continue
		}
		if _, owned := ownedIDs[f.id]; !owned {
			continue
		}
		if f.matchesDynamicPermitSpec() {
			k := wfpFilterKey{layer: f.layerKey, appIDs: canonicalAppIDSet(f.appIDs)}
			if !present[k] {
				if _, wanted := wantKeys[k]; wanted {
					present[k] = true
					continue
				}
			}
		}
		staleOwnedIDs = append(staleOwnedIDs, f.id)
	}

	for _, d := range desired {
		if present[d.key] {
			continue
		}
		present[d.key] = true
		toAdd = append(toAdd, d)
	}
	reused = len(wantKeys) - len(toAdd)
	return toAdd, staleOwnedIDs, reused
}

// isExactArmedState reports whether BFE already has the exact desired standby
// persistent hard blocks (max-2) and owned dynamic soft permits (max-1), with
// zero emergency blocks, zero stale/malformed filters, and zero unowned
// dynamic permits.
func isExactArmedState(existing []wfpFilterEntry, ownedIDs map[uint64]struct{}, chunks [][]appTarget) bool {
	if len(chunks) == 0 {
		return len(existing) == 0
	}
	// If any dynamic filter exists that is NOT owned by our session, do not
	// treat it as clean steady state.
	for _, f := range existing {
		if f.isDynamic() {
			if _, owned := ownedIDs[f.id]; !owned {
				return false
			}
		}
	}
	sAdd, sDel, _ := planStandbyWFPSync(existing, chunks)
	if len(sAdd) != 0 || len(sDel) != 0 {
		return false
	}
	dAdd, dStale, _ := planDynamicPermitSync(existing, ownedIDs, chunks)
	return len(dAdd) == 0 && len(dStale) == 0
}

type guardSyncPlan struct {
	toAdd       []wfpDesiredFilter
	toDelete    []uint64
	reused      int
	permitsSeen int
	path        string // "standby_noop", "emergency_noop", "emergency_commit"
	err         error
}

// Without authoritative targets, keep every installed hard block. A state
// snapshot may be older than the standby filters, so it can only add coverage.
func planGuardRecovery(existing []wfpFilterEntry, chunks [][]appTarget, metaOK bool, permitsSeen int) guardSyncPlan {
	plan := guardSyncPlan{path: "emergency_noop", permitsSeen: permitsSeen}
	promote := !metaOK || permitsSeen != 0
	covered := make(map[wfpFilterKey]bool)
	for _, f := range existing {
		if f.isDynamic() {
			continue
		}
		standby := !promote && f.matchesStandbySpec()
		if f.matchesSpec() || standby {
			covered[wfpFilterKey{layer: f.layerKey, appIDs: canonicalAppIDSet(f.appIDs)}] = true
			plan.reused++
			if standby {
				plan.path = "standby_noop"
			}
		} else if promote {
			plan.toDelete = append(plan.toDelete, f.id)
		}
	}

	_, desired := buildDesiredFilters(chunks)
	for _, d := range desired {
		if !covered[d.key] {
			plan.toAdd = append(plan.toAdd, d)
			covered[d.key] = true
		}
	}
	if promote {
		// Check all max-weight keys first, regardless of enumeration order.
		for _, f := range existing {
			if !f.matchesStandbySpec() {
				continue
			}
			k := wfpFilterKey{layer: f.layerKey, appIDs: canonicalAppIDSet(f.appIDs)}
			if covered[k] {
				continue
			}
			var targets []appTarget
			for _, info := range expandWFPFilterInfo(f) {
				path := info.Program
				if path == "" || strings.ContainsAny(path, "\x00\r\n") {
					path = RuleName
				}
				targets = append(targets, appTarget{path: path, appID: info.appID})
			}
			plan.toAdd = append(plan.toAdd, wfpDesiredFilter{layer: k.layer, targets: targets, key: k})
			covered[k] = true
		}
	}
	if len(covered) == 0 {
		// No known replacement coverage. Leave even unrecognized filters alone.
		plan.toDelete = nil
	} else if len(plan.toAdd) != 0 || len(plan.toDelete) != 0 || !metaOK {
		plan.path = "emergency_commit"
	}
	return plan
}

// planGuardWFPSync decides inside one WFP transaction whether pre-armed
// persistent hard-block filters already enforce full protection with zero
// overlapping permits (verified no-op), or whether max-weight persistent hard
// blocks must be committed immediately.
//
// Invariants:
//   - Never schedules deletion of non-persistent/dynamic filters (foreign
//     dynamic sessions return FWP_E_WRONG_SESSION; guard must never wait for
//     RPC rundown).
//   - With authoritative targets, a verified no-op requires valid metadata,
//     zero dynamic/non-block filters, every desired (layer, chunk) covered by a valid
//     persistent hard-block filter (max or max-2), and zero extraneous
//     persistent filters exist.
//   - On any lingering dynamic permit, missing/changed target, missing
//     metadata, or malformed persistent filter, installs max-weight persistent
//     hard blocks over any dynamic permit and removes stale/standby persistent
//     filters in the same transaction.
func planGuardWFPSync(existing []wfpFilterEntry, chunks [][]appTarget, metaOK bool) guardSyncPlan {
	return planGuardSync(existing, chunks, metaOK, false)
}

func planGuardSync(existing []wfpFilterEntry, chunks [][]appTarget, metaOK, targetsFallback bool) guardSyncPlan {
	hasPermitOrUncertain := false
	permitsSeen := 0
	for _, f := range existing {
		if f.isDynamic() || f.action != fwpActionBlock {
			hasPermitOrUncertain = true
			permitsSeen++
			if f.isDynamic() {
				if w, ok := f.effectiveWeight(); !ok || w >= wfpMaxFilterWeight {
					return guardSyncPlan{
						permitsSeen: permitsSeen,
						path:        "emergency_commit",
						err:         errors.New("wfp guard: unbeatable dynamic filter present in kill-switch sublayer"),
					}
				}
			}
		}
	}

	if len(chunks) == 0 || targetsFallback {
		return planGuardRecovery(existing, chunks, metaOK, permitsSeen)
	}

	// Fast path: verified no-op when metadata is valid, zero permits or dynamic
	// filters are present, and existing persistent hard blocks (max or standby)
	// match the exact desired set with zero extras or duplicates.
	if metaOK && !hasPermitOrUncertain {
		wantKeys, _ := buildDesiredFilters(chunks)
		present := make(map[wfpFilterKey]bool, len(wantKeys))
		allValid := true
		usedStandby := false
		for _, f := range existing {
			isMax := f.matchesSpec()
			isStandby := !isMax && f.matchesStandbySpec()
			if !isMax && !isStandby {
				allValid = false
				break
			}
			k := wfpFilterKey{layer: f.layerKey, appIDs: canonicalAppIDSet(f.appIDs)}
			if _, wanted := wantKeys[k]; !wanted || present[k] {
				allValid = false
				break
			}
			present[k] = true
			if isStandby {
				usedStandby = true
			}
		}
		if allValid && len(present) == len(wantKeys) {
			path := "emergency_noop"
			if usedStandby {
				path = "standby_noop"
			}
			return guardSyncPlan{
				reused: len(wantKeys),
				path:   path,
			}
		}
	}

	// Emergency commit path: require max-weight persistent hard blocks so they
	// strictly beat any lingering dynamic soft permit (max-1). Never delete
	// dynamic filters here (planWFPSync skips them).
	toAdd, toDelete, reused := planWFPSync(existing, chunks)
	path := "emergency_commit"
	if len(toAdd) == 0 && len(toDelete) == 0 && metaOK {
		path = "emergency_noop"
	}
	return guardSyncPlan{
		toAdd:       toAdd,
		toDelete:    toDelete,
		reused:      reused,
		permitsSeen: permitsSeen,
		path:        path,
	}
}

// addDesiredFilters installs desired grouped filters and transparently falls
// back to per-app filters inside the same atomic transaction if BFE rejects
// multiple ALE_APP_ID conditions with FWP_E_DUPLICATE_CONDITION.
func addDesiredFilters(toAdd []wfpDesiredFilter, addGroup func(windows.GUID, []appTarget) error) (added int, usedFallback bool, err error) {
	for _, d := range toAdd {
		if !usedFallback && len(d.targets) > 1 {
			err := addGroup(d.layer, d.targets)
			if err == nil {
				added++
				continue
			}
			if !errors.Is(err, fwpEDuplicateCondition) {
				return added, usedFallback, err
			}
			usedFallback = true
		}
		for _, t := range d.targets {
			if err := addGroup(d.layer, []appTarget{t}); err != nil {
				return added, usedFallback, err
			}
			added++
		}
	}
	return added, usedFallback, nil
}

func addDesiredFiltersWithIDs(toAdd []wfpDesiredFilter, addGroup func(windows.GUID, []appTarget) (uint64, error)) (ids []uint64, usedFallback bool, err error) {
	for _, d := range toAdd {
		if !usedFallback && len(d.targets) > 1 {
			id, err := addGroup(d.layer, d.targets)
			if err == nil {
				ids = append(ids, id)
				continue
			}
			if !errors.Is(err, fwpEDuplicateCondition) {
				return ids, usedFallback, err
			}
			usedFallback = true
		}
		for _, t := range d.targets {
			id, err := addGroup(d.layer, []appTarget{t})
			if err != nil {
				return ids, usedFallback, err
			}
			ids = append(ids, id)
		}
	}
	return ids, usedFallback, nil
}

// enumAshgateFilters lists every filter in BFE owned by AshgateProviderGUID
// across all kill-switch ALE layers.
//
// FwpmFilterCreateEnumHandle0 rejects a non-nil FWPM_FILTER_ENUM_TEMPLATE0
// with a zero layerKey (FWP_E_LAYER_NOT_FOUND / 0x80320004), so we enumerate
// each of our four ALE layers explicitly with providerKey scoped to
// AshgateProviderGUID.
func enumAshgateFilters(engine uintptr) ([]wfpFilterEntry, error) {
	return enumProviderFilters(engine, AshgateProviderGUID)
}

func enumProviderFilters(engine uintptr, provKey windows.GUID) ([]wfpFilterEntry, error) {
	var out []wfpFilterEntry
	for _, layer := range wfpBlockLayers {
		tmpl := fwpmFilterEnumTemplate0{
			providerKey: &provKey,
			layerKey:    layer,
			enumType:    fwpFilterEnumFullyContained,
			actionMask:  0xFFFFFFFF,
		}
		var enumHandle uintptr
		r1, _, _ := procFwpmFilterCreateEnumHandle0.Call(
			engine,
			uintptr(unsafe.Pointer(&tmpl)),
			uintptr(unsafe.Pointer(&enumHandle)),
		)
		runtime.KeepAlive(&tmpl)
		runtime.KeepAlive(&provKey)
		if r1 != 0 {
			if syscall.Errno(r1) == fwpEProviderNotFound {
				return nil, nil
			}
			return nil, wfpErr("FwpmFilterCreateEnumHandle0", r1)
		}
		for {
			var entries **fwpmFilter0
			var count uint32
			r1, _, _ := procFwpmFilterEnum0.Call(
				engine,
				enumHandle,
				256,
				uintptr(unsafe.Pointer(&entries)),
				uintptr(unsafe.Pointer(&count)),
			)
			if r1 != 0 {
				_, _, _ = procFwpmFilterDestroyEnumHandle0.Call(engine, enumHandle)
				return nil, wfpErr("FwpmFilterEnum0", r1)
			}
			if count == 0 || entries == nil {
				if entries != nil {
					fwpmFreeMemory0(unsafe.Pointer(&entries))
				}
				break
			}
			ptrs := unsafe.Slice(entries, count)
			for _, f := range ptrs {
				if f == nil {
					continue
				}
				out = append(out, parseWFPFilter(f))
			}
			fwpmFreeMemory0(unsafe.Pointer(&entries))
		}
		_, _, _ = procFwpmFilterDestroyEnumHandle0.Call(engine, enumHandle)
	}
	return out, nil
}

// cPtr reads a C-allocated pointer from an FWP_VALUE0 union slot returned by
// FwpmFilterEnum0. The target memory lives on the Windows RPC heap (freed via
// FwpmFreeMemory0), never the Go heap.
func cPtr(slot *uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(slot))
}

func parseWFPFilter(f *fwpmFilter0) wfpFilterEntry {
	e := wfpFilterEntry{
		id:                  f.filterID,
		layerKey:            f.layerKey,
		subLayerKey:         f.subLayerKey,
		flags:               f.flags,
		action:              f.action.typ,
		weightType:          f.weight.typ,
		effectiveWeightType: f.effectiveWeight.typ,
	}
	if f.providerKey != nil {
		e.providerKey = *f.providerKey
	}
	if f.displayData.description != nil {
		e.description = windows.UTF16PtrToString(f.displayData.description)
	}
	if f.providerData.size > 0 && f.providerData.data != nil {
		e.programs = decodeProviderPaths(unsafe.Slice(f.providerData.data, f.providerData.size))
	}
	if f.weight.typ == fwpUint64 && f.weight.value != 0 {
		e.weightVal = *(*uint64)(cPtr(&f.weight.value))
	}
	if f.effectiveWeight.typ == fwpUint64 && f.effectiveWeight.value != 0 {
		e.effectiveWeightVal = *(*uint64)(cPtr(&f.effectiveWeight.value))
	}
	if f.numFilterConditions > 0 && f.filterCondition != nil {
		var seenAppID map[string]struct{}
		inAppRun := false
		appRunEnded := false
		unexpectedCond := false
		nonConsecutive := false
		dupAppID := false
		loopbackCount := 0
		conds := unsafe.Slice(f.filterCondition, f.numFilterConditions)
		scope, global := globalScopes[strings.TrimPrefix(e.description, GlobalTarget)]
		if global && strings.HasPrefix(e.description, GlobalTarget) {
			if len(conds) != 3 {
				return e
			}
			var self, remote bool
			for i := range conds {
				c := &conds[i]
				switch {
				case c.fieldKey == fwpmConditionALEAppID && c.matchType == fwpMatchNotEqual && c.conditionValue.typ == fwpByteBlobType && c.conditionValue.value != 0:
					blob := (*fwpByteBlob)(cPtr(&c.conditionValue.value))
					id, err := ownAppID()
					self = err == nil && blob.data != nil && bytes.Equal(id, unsafe.Slice(blob.data, blob.size))
				case c.fieldKey == fwpmConditionFlags && c.matchType == fwpMatchFlagsNoneSet && c.conditionValue.typ == fwpUint32 && uint32(c.conditionValue.value) == fwpConditionFlagIsLoopback:
					e.hasLoopback = true
				default:
					remote = scope.matches(c)
				}
			}
			e.validConditions = self && remote && e.hasLoopback
			e.appIDs = [][]byte{[]byte(e.description)}
			e.programs = []string{e.description}
			return e
		}
		for i := range conds {
			c := &conds[i]
			switch {
			case c.fieldKey == fwpmConditionALEAppID && c.matchType == fwpMatchEqual && c.conditionValue.typ == fwpByteBlobType && c.conditionValue.value != 0:
				blob := (*fwpByteBlob)(cPtr(&c.conditionValue.value))
				if blob.size == 0 || blob.data == nil {
					if inAppRun {
						appRunEnded = true
					}
					unexpectedCond = true
					continue
				}
				if appRunEnded {
					nonConsecutive = true
				}
				inAppRun = true
				raw := append([]byte(nil), unsafe.Slice(blob.data, blob.size)...)
				if seenAppID == nil {
					seenAppID = make(map[string]struct{}, f.numFilterConditions)
				}
				key := string(raw)
				if _, dup := seenAppID[key]; dup {
					dupAppID = true
				} else {
					seenAppID[key] = struct{}{}
				}
				e.appIDs = append(e.appIDs, raw)
			case c.fieldKey == fwpmConditionFlags && c.matchType == fwpMatchFlagsNoneSet && c.conditionValue.typ == fwpUint32 && uint32(c.conditionValue.value) == fwpConditionFlagIsLoopback:
				if inAppRun {
					appRunEnded = true
				}
				e.hasLoopback = true
				loopbackCount++
			default:
				if inAppRun {
					appRunEnded = true
				}
				unexpectedCond = true
			}
		}
		e.validConditions = !unexpectedCond && !nonConsecutive && !dupAppID && loopbackCount == 1 && len(e.appIDs) > 0
	}
	return e
}

func (e wfpFilterEntry) isDynamic() bool {
	return (e.flags & (fwpmFilterFlagPersistent | fwpmFilterFlagBoottime)) == 0
}

func (e wfpFilterEntry) effectiveWeight() (uint64, bool) {
	if e.effectiveWeightType == fwpUint64 {
		return e.effectiveWeightVal, true
	}
	if e.weightType == fwpUint64 {
		return e.weightVal, true
	}
	return 0, false
}

func (e wfpFilterEntry) matchesExactWeight(want uint64) bool {
	if e.weightType != fwpUint64 || e.weightVal != want {
		return false
	}
	if e.effectiveWeightType != 0 && (e.effectiveWeightType != fwpUint64 || e.effectiveWeightVal != want) {
		return false
	}
	return true
}

func (e wfpFilterEntry) matchesBlockWeight(want uint64) bool {
	wantFlags := uint32(fwpmFilterFlagPersistent | fwpmFilterFlagClearActionRight)
	forbidFlags := uint32(fwpmFilterFlagBoottime | fwpmFilterFlagDisabled)
	return e.subLayerKey == AshgateSubLayerGUID &&
		(e.flags&wantFlags) == wantFlags &&
		(e.flags&forbidFlags) == 0 &&
		e.action == fwpActionBlock &&
		e.matchesExactWeight(want) &&
		e.hasLoopback &&
		e.validConditions
}

// matchesSpec reports whether e is a valid max-weight persistent hard-block
// filter (used for normal, emergency, and transfer protection).
func (e wfpFilterEntry) matchesSpec() bool {
	return e.matchesBlockWeight(wfpMaxFilterWeight)
}

// matchesStandbySpec reports whether e is a valid pre-armed standby persistent
// hard-block filter (weight max-2).
func (e wfpFilterEntry) matchesStandbySpec() bool {
	return e.matchesBlockWeight(wfpStandbyFilterWeight)
}

// matchesHardBlockSpec reports whether e is a valid persistent hard-block
// filter (either emergency max-weight or standby max-2).
func (e wfpFilterEntry) matchesHardBlockSpec() bool {
	return e.matchesSpec() || e.matchesStandbySpec()
}

// matchesDynamicPermitSpec reports whether e is a valid dynamic soft-permit
// filter (weight max-1, non-persistent, no CLEAR_ACTION_RIGHT, same AppIDs and
// loopback exclusion, inside AshgateSubLayerGUID).
func (e wfpFilterEntry) matchesDynamicPermitSpec() bool {
	forbidFlags := uint32(fwpmFilterFlagPersistent | fwpmFilterFlagBoottime | fwpmFilterFlagClearActionRight | fwpmFilterFlagDisabled)
	return e.subLayerKey == AshgateSubLayerGUID &&
		(e.flags&forbidFlags) == 0 &&
		e.action == fwpActionPermit &&
		e.matchesExactWeight(wfpPermitFilterWeight) &&
		e.hasLoopback &&
		e.validConditions
}

func ensureProvider(engine uintptr, provKey windows.GUID) (created bool, err error) {
	hasProv, err := fwpmProviderGetByKey0(engine, &provKey)
	if err != nil {
		return false, err
	}
	if !hasProv {
		provName, err := windows.UTF16PtrFromString(wfpProviderName)
		if err != nil {
			return false, err
		}
		provDesc, err := windows.UTF16PtrFromString("Ashgate Kill Switch WFP provider")
		if err != nil {
			return false, err
		}
		prov := fwpmProvider0{
			providerKey: provKey,
			displayData: fwpmDisplayData0{name: provName, description: provDesc},
			flags:       fwpmProviderFlagPersistent,
		}
		if err := fwpmProviderAdd0(engine, &prov); err != nil && !errors.Is(err, fwpEAlreadyExists) {
			return false, err
		}
		runtime.KeepAlive(provName)
		runtime.KeepAlive(provDesc)
		created = true
	}

	return created, nil
}

func ensureProviderAndSubLayer(engine uintptr) (created bool, err error) {
	provKey := AshgateProviderGUID
	created, err = ensureProvider(engine, provKey)
	if err != nil {
		return false, err
	}
	slKey := AshgateSubLayerGUID
	hasSL, slPersistent, slWeight, err := fwpmSubLayerGetSpec0(engine, &slKey)
	if err != nil {
		return created, err
	}
	if hasSL {
		if !slPersistent || slWeight == 0 {
			return created, fmt.Errorf("wfp: kill switch sublayer spec mismatch (persistent=%v weight=0x%04x)", slPersistent, slWeight)
		}
		return created, nil
	}
	if !hasSL {
		slName, err := windows.UTF16PtrFromString(wfpSubLayerName)
		if err != nil {
			return created, err
		}
		slDesc, err := windows.UTF16PtrFromString("Ashgate Kill Switch high-priority block sublayer")
		if err != nil {
			return created, err
		}
		sl := fwpmSubLayer0{
			subLayerKey: AshgateSubLayerGUID,
			displayData: fwpmDisplayData0{name: slName, description: slDesc},
			flags:       fwpmSubLayerFlagPersistent,
			providerKey: &provKey,
			weight:      wfpMaxSubLayerWeight,
		}
		if err := fwpmSubLayerAdd0(engine, &sl); err != nil && !errors.Is(err, fwpEAlreadyExists) {
			return created, err
		}
		runtime.KeepAlive(slName)
		runtime.KeepAlive(slDesc)
		runtime.KeepAlive(&provKey)
		created = true
	}
	return created, nil
}

// addFilterGroup adds one grouped ALE filter covering all targets in the chunk
// under provKey inside AshgateSubLayerGUID. All FWPM_CONDITION_ALE_APP_ID
// conditions are placed consecutively so WFP evaluates them with OR semantics,
// AND-ed with the trailing FWPM_CONDITION_FLAGS loopback exclusion.
func addFilterGroup(engine uintptr, provKey, layer windows.GUID, targets []appTarget, name string, flags, action uint32, weight uint64) (uint64, error) {
	if len(targets) == 0 {
		return 0, nil
	}
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	desc := targets[0].path
	if len(targets) > 1 {
		desc = fmt.Sprintf("%s (%d)", RuleName, len(targets))
	}
	desc16, err := windows.UTF16PtrFromString(desc)
	if err != nil {
		return 0, err
	}
	provData := encodeProviderPaths(targets)

	appBlobs := make([]fwpByteBlob, len(targets))
	conds := make([]fwpmFilterCondition0, len(targets)+1)
	for i, t := range targets {
		if len(t.appID) == 0 {
			return 0, errors.New("wfp: empty ALE_APP_ID")
		}
		appBlobs[i] = fwpByteBlob{
			size: uint32(len(t.appID)),
			data: &t.appID[0],
		}
		conds[i] = fwpmFilterCondition0{
			fieldKey:  fwpmConditionALEAppID,
			matchType: fwpMatchEqual,
			conditionValue: fwpValue0{
				typ:   fwpByteBlobType,
				value: uintptr(unsafe.Pointer(&appBlobs[i])),
			},
		}
	}
	conds[len(targets)] = fwpmFilterCondition0{
		fieldKey:  fwpmConditionFlags,
		matchType: fwpMatchFlagsNoneSet,
		conditionValue: fwpValue0{
			typ:   fwpUint32,
			value: uintptr(fwpConditionFlagIsLoopback),
		},
	}
	// Use identical scope for standby, live permit and emergency filters.
	// Exempt only the current executable (including embedded Xray).
	var bounds *addressRange
	if strings.HasPrefix(desc, GlobalTarget) {
		scope, ok := globalScopes[strings.TrimPrefix(desc, GlobalTarget)]
		if !ok {
			return 0, errors.New("invalid global scope")
		}
		id, err := ownAppID()
		if err != nil {
			return 0, err
		}
		appBlobs[0] = fwpByteBlob{size: uint32(len(id)), data: &id[0]}
		conds[0].matchType = fwpMatchNotEqual
		bounds = new(addressRange)
		conds = append(conds, scope.condition(bounds))
	}
	w := weight
	filter := fwpmFilter0{
		displayData:         fwpmDisplayData0{name: name16, description: desc16},
		flags:               flags,
		providerKey:         &provKey,
		layerKey:            layer,
		subLayerKey:         AshgateSubLayerGUID,
		weight:              fwpValue0{typ: fwpUint64, value: uintptr(unsafe.Pointer(&w))},
		numFilterConditions: uint32(len(conds)),
		filterCondition:     &conds[0],
		action:              fwpmAction0{typ: action},
	}
	if len(provData) > 0 {
		filter.providerData = fwpByteBlob{
			size: uint32(len(provData)),
			data: &provData[0],
		}
	}
	id, err := fwpmFilterAdd0(engine, &filter)
	runtime.KeepAlive(name16)
	runtime.KeepAlive(desc16)
	runtime.KeepAlive(provData)
	runtime.KeepAlive(targets)
	runtime.KeepAlive(bounds)
	runtime.KeepAlive(appBlobs)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(&provKey)
	runtime.KeepAlive(&w)
	runtime.KeepAlive(&filter)
	return id, err
}

func addBlockFilterGroup(engine uintptr, provKey, layer windows.GUID, targets []appTarget) error {
	_, err := addFilterGroup(
		engine, provKey, layer, targets,
		RuleName,
		fwpmFilterFlagPersistent|fwpmFilterFlagClearActionRight,
		fwpActionBlock,
		wfpMaxFilterWeight,
	)
	return err
}

func addStandbyBlockFilterGroup(engine uintptr, provKey, layer windows.GUID, targets []appTarget) error {
	_, err := addFilterGroup(
		engine, provKey, layer, targets,
		RuleName+" (standby)",
		fwpmFilterFlagPersistent|fwpmFilterFlagClearActionRight,
		fwpActionBlock,
		wfpStandbyFilterWeight,
	)
	return err
}

func addDynamicPermitFilterGroup(engine uintptr, provKey, layer windows.GUID, targets []appTarget) (uint64, error) {
	return addFilterGroup(
		engine, provKey, layer, targets,
		RuleName+" (permit)",
		fwpmFilterFlagNone, // non-persistent, NO CLEAR_ACTION_RIGHT -> soft permit inside AshgateSubLayerGUID only
		fwpActionPermit,
		wfpPermitFilterWeight,
	)
}

// wfpORUnsupported is set if the local BFE ever rejects multi-AppID OR
// conditions with FWP_E_DUPLICATE_CONDITION, so subsequent Sync calls reuse
// single-app filters without write churn.
var wfpORUnsupported atomic.Bool

// wfpBackend is the production Windows Backend backed directly by WFP
// (fwpuclnt.dll). Persistent Sync/Clear/Cleanup run inside a single WFP
// transaction; Arm keeps persistent standby hard blocks (max-2) shadowed in
// AshgateSubLayerGUID by process-scoped dynamic soft permits (max-1).
type wfpBackend struct {
	mu           sync.Mutex
	dynEngine    uintptr
	dynFilterIDs map[uint64]struct{}
	stats        *blockStats
	guardMode    bool
}

var _ PrearmBackend = (*wfpBackend)(nil)

func newDefaultBackend() Backend { return &wfpBackend{} }

// Older releases clear their own provider on exit when the permanent kill
// switch is off. Keep the transfer filters under a separate persistent key.
var transferProvider = windows.GUID{Data1: 0x56408cb2, Data2: 0xb251, Data3: 0x4910, Data4: [8]byte{0x92, 0xb3, 0x88, 0x13, 0x5c, 0x22, 0xa0, 0x71}}

func ProtectTransfer(paths []string) error {
	b := &wfpBackend{}
	_, err := b.syncProviderLocked(paths, transferProvider)
	return err
}

// finishSync marks the first instant the complete desired set is known active.
// A no-op needs no write commit. Sync aborts the unchanged transaction on return.
func finishSync(changed bool, commit func() error, stats *blockStats) error {
	if changed {
		start := time.Now()
		err := commit()
		end := time.Now()
		stats.commit = end.Sub(start)
		if err != nil {
			return err
		}
		stats.activeAt = end
	} else {
		stats.activeAt = time.Now()
	}
	return nil
}

const guardAppIDWorkers = 4

type appIDResult struct {
	id  []byte
	err error
}

// resolveGuardAppIDs finishes all lookups before opening the WFP transaction.
// A worker writes only its own slots. Sync consumes results in input order,
// preserving the serial missing-path and error handling. Nothing is cached.
func resolveGuardAppIDs(paths []string, resolve func(string) ([]byte, error)) []appIDResult {
	results := make([]appIDResult, len(paths))
	workers := min(guardAppIDWorkers, len(paths))
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Go(func() {
			for i := worker; i < len(paths); i += workers {
				results[i].id, results[i].err = resolve(paths[i])
			}
		})
	}
	wg.Wait()
	return results
}

func resolveAppTargets(paths []string, parallel bool) (targets []appTarget, applied []string, err error) {
	targets = make([]appTarget, 0, len(paths))
	var resolved []appIDResult
	if parallel && len(paths) > 1 {
		resolved = resolveGuardAppIDs(paths, appIDFromPath)
	}
	for i, p := range paths {
		var appID []byte
		if resolved != nil {
			appID, err = resolved[i].id, resolved[i].err
		} else {
			appID, err = appIDFromPath(p)
		}
		if errors.Is(err, errPathMissing) {
			// Drive or executable does not exist on disk and cannot be launched;
			// skip it rather than aborting protection for all other apps.
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		targets = append(targets, appTarget{path: p, appID: appID})
		applied = append(applied, p)
	}
	return targets, applied, nil
}

func (b *wfpBackend) closeDynamicLocked() {
	if b.dynEngine != 0 {
		fwpmEngineClose0(b.dynEngine)
		b.dynEngine = 0
	}
	clear(b.dynFilterIDs)
}

func (b *wfpBackend) HasDynamicPermits() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dynEngine != 0
}

func (b *wfpBackend) Disarm() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closeDynamicLocked()
	return nil
}

func checkMetadataOK(engine uintptr) (hasProv, hasSL, slPersistent bool, slWeight uint16, err error) {
	provKey := AshgateProviderGUID
	hasProv, err = fwpmProviderGetByKey0(engine, &provKey)
	if err != nil {
		return false, false, false, 0, err
	}
	slKey := AshgateSubLayerGUID
	hasSL, slPersistent, slWeight, err = fwpmSubLayerGetSpec0(engine, &slKey)
	if err != nil {
		return hasProv, false, false, 0, err
	}
	return hasProv, hasSL, slPersistent, slWeight, nil
}

// Arm pre-arms persistent standby hard blocks (max-2) and shadows them in
// AshgateSubLayerGUID with process-scoped dynamic soft permits (max-1).
//
// Sequence (make-before-break, fail-closed):
//  0. Ensure persistent provider + sublayer (request weight 0xFFFF) exist.
//  1. Open/reuse dynamic session and add missing dynamic soft permits (keeping
//     any previous dynamic permits temporarily so active apps are not disrupted
//     while standby filters transition).
//  2. Invoke beforeLift() to re-verify capture liveness immediately before
//     modifying persistent blocks. On error, close dynamic session and abort.
//  3. In one persistent transaction, add missing standby hard blocks (max-2)
//     and delete emergency (max) / stale / malformed persistent filters. On
//     error, close dynamic session (fail closed).
//  4. Remove stale owned dynamic permits and confirm dynamic session liveness.
func (b *wfpBackend) Arm(paths []string, beforeLift func() error) ([]string, error) {
	targets, applied, err := resolveAppTargets(paths, false)
	if err != nil {
		return nil, err
	}
	maxPerFilter := wfpMaxAppsPerFilter
	if wfpORUnsupported.Load() {
		maxPerFilter = 1
	}
	chunks := prepareAppTargetChunks(targets, maxPerFilter)

	b.mu.Lock()
	defer b.mu.Unlock()

	if len(chunks) == 0 {
		return nil, b.clearLocked()
	}

	// Fast steady-state path: probe our existing dynamic session and verify
	// both persistent standby blocks and owned dynamic soft permits in one pass.
	if b.dynEngine != 0 {
		hasProv, hasSL, slPersistent, slWeight, metaErr := checkMetadataOK(b.dynEngine)
		if metaErr != nil {
			// Dynamic session invalidated (e.g., BFE restarted): rebuild cleanly.
			b.closeDynamicLocked()
		} else if existing, enumErr := enumProviderFilters(b.dynEngine, AshgateProviderGUID); enumErr != nil {
			b.closeDynamicLocked()
		} else if hasProv && hasSL && slPersistent && slWeight != 0 &&
			isExactArmedState(existing, b.dynFilterIDs, chunks) {
			if beforeLift != nil {
				if err := beforeLift(); err != nil {
					b.closeDynamicLocked()
					return nil, err
				}
			}
			return applied, nil
		}
	}

	persistEngine, err := fwpmEngineOpen0()
	if err != nil {
		b.closeDynamicLocked()
		return nil, err
	}
	defer fwpmEngineClose0(persistEngine)

	// Step 0: verify or create persistent provider + sublayer before adding any
	// dynamic filters that link to them.
	hasProv, hasSL, slPersistent, slWeight, err := checkMetadataOK(persistEngine)
	if err != nil {
		b.closeDynamicLocked()
		return nil, err
	}
	if hasSL && (!slPersistent || slWeight == 0) {
		b.closeDynamicLocked()
		return nil, fmt.Errorf("wfp: kill switch sublayer spec mismatch (persistent=%v weight=0x%04x)", slPersistent, slWeight)
	}
	if !hasProv || !hasSL {
		if err := fwpmTransactionBegin0(persistEngine); err != nil {
			b.closeDynamicLocked()
			return nil, err
		}
		if _, err := ensureProviderAndSubLayer(persistEngine); err != nil {
			fwpmTransactionAbort0(persistEngine)
			b.closeDynamicLocked()
			return nil, err
		}
		if err := fwpmTransactionCommit0(persistEngine); err != nil {
			fwpmTransactionAbort0(persistEngine)
			b.closeDynamicLocked()
			return nil, err
		}
	}

	// Step 1: open/reuse dynamic session and add needed soft permits (max-1),
	// keeping any stale owned dynamic permits until Step 3 commits new standby
	// blocks so removing a target never causes a transient block.
	dynStale, _, dynFallback, err := b.addDynamicPermitsLocked(chunks)
	if err != nil {
		b.closeDynamicLocked()
		return nil, NewDynamicArmError(err)
	}
	if dynFallback {
		wfpORUnsupported.Store(true)
		chunks = prepareAppTargetChunks(targets, 1)
	}

	// Step 2: re-check capture liveness immediately before committing standby
	// filters (which removes any max-weight emergency/normal hard blocks).
	if beforeLift != nil {
		if err := beforeLift(); err != nil {
			b.closeDynamicLocked()
			return nil, err
		}
	}

	// Step 3: single atomic persistent transaction installing standby hard
	// blocks (max-2) before deleting max-weight or stale persistent filters.
	if err := installStandbyBlocks(persistEngine, chunks); err != nil {
		b.closeDynamicLocked()
		return nil, err
	}

	// Step 4: delete stale owned dynamic permits now that old standby filters
	// are gone, or probe dynamic session liveness after persistent commit.
	if len(dynStale) > 0 {
		if err := b.deleteOwnedDynamicFiltersLocked(dynStale); err != nil {
			b.closeDynamicLocked()
			return nil, err
		}
	} else {
		provKey := AshgateProviderGUID
		if _, err := fwpmProviderGetByKey0(b.dynEngine, &provKey); err != nil {
			b.closeDynamicLocked()
			return nil, err
		}
	}

	return applied, nil
}

// Release the BFE write lock before touching the dynamic session, including
// on a no-op or a failed commit. Closing that session also needs the lock.
func installStandbyBlocks(persistEngine uintptr, chunks [][]appTarget) error {
	if err := fwpmTransactionBegin0(persistEngine); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			fwpmTransactionAbort0(persistEngine)
		}
	}()

	createdMeta, err := ensureProviderAndSubLayer(persistEngine)
	if err != nil {
		return err
	}
	existing, err := enumProviderFilters(persistEngine, AshgateProviderGUID)
	if err != nil {
		return err
	}
	toAdd, toDelete, _ := planStandbyWFPSync(existing, chunks)
	added, usedFallback, err := addDesiredFilters(toAdd, func(layer windows.GUID, group []appTarget) error {
		return addStandbyBlockFilterGroup(persistEngine, AshgateProviderGUID, layer, group)
	})
	if err != nil {
		return err
	}
	if usedFallback {
		wfpORUnsupported.Store(true)
	}
	deleted := 0
	for _, id := range toDelete {
		if err := fwpmFilterDeleteById0(persistEngine, id); err != nil {
			return err
		}
		deleted++
	}
	if createdMeta || added != 0 || deleted != 0 {
		if err := fwpmTransactionCommit0(persistEngine); err != nil {
			return err
		}
		committed = true
	}
	return nil
}

func (b *wfpBackend) addDynamicPermitsLocked(chunks [][]appTarget) (staleOwned, addedIDs []uint64, usedFallback bool, err error) {
	reusedHandle := b.dynEngine != 0
	for attempt := 0; attempt < 2; attempt++ {
		if b.dynEngine == 0 {
			dyn, openErr := fwpmEngineOpenDynamic0()
			if openErr != nil {
				return nil, nil, false, openErr
			}
			b.dynEngine = dyn
			if b.dynFilterIDs == nil {
				b.dynFilterIDs = make(map[uint64]struct{}, len(chunks)*len(wfpBlockLayers))
			} else {
				clear(b.dynFilterIDs)
			}
		}

		if err = fwpmTransactionBegin0(b.dynEngine); err != nil {
			if reusedHandle && attempt == 0 {
				b.closeDynamicLocked()
				reusedHandle = false
				continue
			}
			return nil, nil, false, err
		}

		existing, enumErr := enumProviderFilters(b.dynEngine, AshgateProviderGUID)
		if enumErr != nil {
			fwpmTransactionAbort0(b.dynEngine)
			if reusedHandle && attempt == 0 {
				b.closeDynamicLocked()
				reusedHandle = false
				continue
			}
			return nil, nil, false, enumErr
		}

		toAdd, stale, _ := planDynamicPermitSync(existing, b.dynFilterIDs, chunks)
		ids, fb, addErr := addDesiredFiltersWithIDs(toAdd, func(layer windows.GUID, group []appTarget) (uint64, error) {
			return addDynamicPermitFilterGroup(b.dynEngine, AshgateProviderGUID, layer, group)
		})
		if addErr != nil {
			fwpmTransactionAbort0(b.dynEngine)
			return nil, nil, fb, addErr
		}
		if len(ids) > 0 {
			if commitErr := fwpmTransactionCommit0(b.dynEngine); commitErr != nil {
				fwpmTransactionAbort0(b.dynEngine)
				return nil, nil, fb, commitErr
			}
			if b.dynFilterIDs == nil {
				b.dynFilterIDs = make(map[uint64]struct{}, len(ids))
			}
			for _, id := range ids {
				b.dynFilterIDs[id] = struct{}{}
			}
		} else {
			fwpmTransactionAbort0(b.dynEngine)
		}
		return stale, ids, fb, nil
	}
	return nil, nil, false, err
}

func (b *wfpBackend) deleteOwnedDynamicFiltersLocked(ids []uint64) error {
	if b.dynEngine == 0 || len(ids) == 0 {
		return nil
	}
	if err := fwpmTransactionBegin0(b.dynEngine); err != nil {
		return err
	}
	for _, id := range ids {
		if _, owned := b.dynFilterIDs[id]; !owned {
			continue
		}
		if err := fwpmFilterDeleteById0(b.dynEngine, id); err != nil {
			fwpmTransactionAbort0(b.dynEngine)
			return err
		}
	}
	if err := fwpmTransactionCommit0(b.dynEngine); err != nil {
		fwpmTransactionAbort0(b.dynEngine)
		return err
	}
	for _, id := range ids {
		delete(b.dynFilterIDs, id)
	}
	return nil
}

func (b *wfpBackend) Sync(paths []string) ([]string, error) {
	if b.guardMode {
		return b.syncGuard(paths)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	applied, err := b.syncProviderLocked(paths, AshgateProviderGUID)
	if err != nil {
		return nil, err
	}
	// Max-weight persistent hard blocks are now committed (strictly beating any
	// max-1 dynamic soft permits); close our dynamic session so no permits linger.
	b.closeDynamicLocked()
	return applied, nil
}

// syncGuard runs inside the one-shot crash-guard process. In a single WFP
// transaction it verifies that zero overlapping dynamic/permit filters exist
// and all current targets are hard-blocked across all 4 ALE layers (confirmed
// no-op with zero persistent commit). On any lingering dynamic permit, target
// drift, missing metadata, or uncertainty, it commits max-weight persistent
// hard blocks over any dynamic permit without waiting for RPC rundown and
// without attempting to delete foreign dynamic filters.
func (b *wfpBackend) syncGuard(paths []string) ([]string, error) {
	stats := b.stats
	if stats == nil {
		stats = &blockStats{}
	}
	start := time.Now()
	targets, applied, err := resolveAppTargets(paths, b.stats != nil)
	stats.appID = time.Since(start)
	if err != nil {
		return nil, err
	}
	maxPerFilter := wfpMaxAppsPerFilter
	if wfpORUnsupported.Load() {
		maxPerFilter = 1
	}
	chunks := prepareAppTargetChunks(targets, maxPerFilter)

	start = time.Now()
	engine, err := fwpmEngineOpen0()
	stats.open = time.Since(start)
	if err != nil {
		return nil, err
	}
	defer func() {
		t := time.Now()
		fwpmEngineClose0(engine)
		stats.close = time.Since(t)
	}()

	start = time.Now()
	err = fwpmTransactionBegin0(engine)
	stats.begin = time.Since(start)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			fwpmTransactionAbort0(engine)
		}
	}()

	start = time.Now()
	hasProv, hasSL, slPersistent, slWeight, err := checkMetadataOK(engine)
	if err != nil {
		stats.metadata = time.Since(start)
		return nil, err
	}
	if hasSL && (!slPersistent || slWeight == 0) {
		stats.metadata = time.Since(start)
		return nil, fmt.Errorf("wfp guard: kill switch sublayer spec mismatch (persistent=%v weight=0x%04x)", slPersistent, slWeight)
	}
	metaOK := hasProv && hasSL && slPersistent && slWeight != 0
	stats.metadata = time.Since(start)

	start = time.Now()
	existing, err := enumProviderFilters(engine, AshgateProviderGUID)
	stats.enum = time.Since(start)
	if err != nil {
		return nil, err
	}

	plan := planGuardSync(existing, chunks, metaOK, stats.targetsFallback)
	stats.reused = plan.reused
	stats.permitsSeen = plan.permitsSeen
	stats.guardPath = plan.path
	if plan.err != nil {
		return nil, plan.err
	}

	var createdMeta bool
	if !metaOK && (len(plan.toAdd) > 0 || plan.reused > 0) {
		metaStart := time.Now()
		createdMeta, err = ensureProviderAndSubLayer(engine)
		stats.metadata += time.Since(metaStart)
		if err != nil {
			return nil, err
		}
	}

	// Add missing max-weight filters BEFORE deleting standby/stale persistent
	// filters so protection never drops even for a single packet.
	start = time.Now()
	added, usedFallback, err := addDesiredFilters(plan.toAdd, func(layer windows.GUID, group []appTarget) error {
		return addBlockFilterGroup(engine, AshgateProviderGUID, layer, group)
	})
	stats.added = added
	stats.add = time.Since(start)
	if err != nil {
		return nil, err
	}
	if usedFallback {
		wfpORUnsupported.Store(true)
	}

	start = time.Now()
	for _, id := range plan.toDelete {
		if err := fwpmFilterDeleteById0(engine, id); err != nil {
			stats.remove = time.Since(start)
			return nil, err
		}
		stats.deleted++
	}
	stats.remove = time.Since(start)
	changed := createdMeta || stats.added != 0 || stats.deleted != 0
	if err := finishSync(changed, func() error { return fwpmTransactionCommit0(engine) }, stats); err != nil {
		return nil, err
	}
	committed = changed
	if len(chunks) == 0 || stats.targetsFallback {
		for _, f := range existing {
			if f.isDynamic() || (!f.matchesSpec() && !f.matchesStandbySpec()) {
				continue
			}
			for _, info := range expandWFPFilterInfo(f) {
				if info.Program != "" {
					applied = append(applied, info.Program)
				}
			}
		}
	}
	return applied, nil
}

func (b *wfpBackend) syncProviderLocked(paths []string, provider windows.GUID) ([]string, error) {
	stats := b.stats
	if stats == nil {
		stats = &blockStats{}
	}
	start := time.Now()
	targets, applied, err := resolveAppTargets(paths, b.stats != nil)
	stats.appID = time.Since(start)
	if err != nil {
		return nil, err
	}
	maxPerFilter := wfpMaxAppsPerFilter
	if wfpORUnsupported.Load() {
		maxPerFilter = 1
	}
	chunks := prepareAppTargetChunks(targets, maxPerFilter)

	start = time.Now()
	engine, err := fwpmEngineOpen0()
	stats.open = time.Since(start)
	if err != nil {
		return nil, err
	}
	defer func() {
		t := time.Now()
		fwpmEngineClose0(engine)
		stats.close = time.Since(t)
	}()

	start = time.Now()
	err = fwpmTransactionBegin0(engine)
	stats.begin = time.Since(start)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			fwpmTransactionAbort0(engine)
		}
	}()

	start = time.Now()
	var createdMeta bool
	if len(chunks) > 0 {
		createdMeta, err = ensureProviderAndSubLayer(engine)
		if err == nil && provider != AshgateProviderGUID {
			var added bool
			added, err = ensureProvider(engine, provider)
			createdMeta = createdMeta || added
		}
		stats.metadata = time.Since(start)
		if err != nil {
			return nil, err
		}
	}

	start = time.Now()
	existing, err := enumProviderFilters(engine, provider)
	stats.enum = time.Since(start)
	if err != nil {
		return nil, err
	}

	toAdd, toDelete, reused := planProviderWFPSync(provider, existing, chunks)

	// Add missing filters BEFORE deleting stale ones so there is no gap
	// without protection even if the target list changes.
	stats.reused = reused
	start = time.Now()
	added, usedFallback, err := addDesiredFilters(toAdd, func(layer windows.GUID, group []appTarget) error {
		return addBlockFilterGroup(engine, provider, layer, group)
	})
	stats.added = added
	stats.add = time.Since(start)
	if err != nil {
		return nil, err
	}
	if usedFallback {
		wfpORUnsupported.Store(true)
	}

	start = time.Now()
	for _, id := range toDelete {
		if err := fwpmFilterDeleteById0(engine, id); err != nil {
			stats.remove = time.Since(start)
			return nil, err
		}
		stats.deleted++
	}
	stats.remove = time.Since(start)
	changed := createdMeta || stats.added != 0 || stats.deleted != 0
	if err := finishSync(changed, func() error { return fwpmTransactionCommit0(engine) }, stats); err != nil {
		return nil, err
	}
	committed = changed
	return applied, nil
}

func (b *wfpBackend) Clear() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.clearLocked()
}

// Keep permits in place while disabling protection on a live tunnel. A failed
// persistent delete must not unexpectedly activate the standby blocks.
func (b *wfpBackend) clearLocked() error {
	if err := clearProvider(AshgateProviderGUID, nil); err != nil {
		return err
	}
	b.closeDynamicLocked()
	return nil
}

// Check ownership inside the WFP write transaction. An outgoing GUI's
// delayed startup sync must not remove filters just installed by a successor.
func FinishTransfer(outgoing func() bool) error { return clearProvider(transferProvider, outgoing) }

func clearProvider(provider windows.GUID, outgoing func() bool) error {
	engine, err := fwpmEngineOpen0()
	if err != nil {
		return err
	}
	defer fwpmEngineClose0(engine)

	if err := fwpmTransactionBegin0(engine); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			fwpmTransactionAbort0(engine)
		}
	}()

	if provider == transferProvider {
		exists, e := fwpmProviderGetByKey0(engine, &provider)
		if e != nil || !exists {
			return e
		}
		if outgoing != nil && outgoing() {
			return errors.New("идёт передача управления Ashgate")
		}
	}
	existing, err := enumProviderFilters(engine, provider)
	if err != nil {
		return err
	}
	for _, f := range existing {
		// Only the owning dynamic session can delete its permits.
		if provider == AshgateProviderGUID && f.isDynamic() {
			continue
		}
		if err := fwpmFilterDeleteById0(engine, f.id); err != nil {
			return err
		}
	}

	if provider == transferProvider {
		if err := fwpmProviderDeleteByKey0(engine, &provider); err != nil {
			return err
		}
	}
	if err := fwpmTransactionCommit0(engine); err != nil {
		return err
	}
	committed = true
	return nil
}

func (b *wfpBackend) Cleanup() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closeDynamicLocked()
	if err := FinishTransfer(nil); err != nil {
		return err
	}
	var lastErr error
	for attempt := range 6 {
		err := cleanupAshgateOnce()
		if err == nil {
			return nil
		}
		lastErr = err
		// If a dead Ashgate process's dynamic session is still completing RPC
		// rundown in BFE, retry briefly before failing cleanup/uninstall.
		if !errors.Is(err, fwpEWrongSession) && !errors.Is(err, fwpEInUse) {
			return err
		}
		if attempt < 5 {
			time.Sleep(50 * time.Millisecond)
		}
	}
	return lastErr
}

func cleanupAshgateOnce() error {
	engine, err := fwpmEngineOpen0()
	if err != nil {
		return err
	}
	defer fwpmEngineClose0(engine)

	if err := fwpmTransactionBegin0(engine); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			fwpmTransactionAbort0(engine)
		}
	}()

	existing, err := enumAshgateFilters(engine)
	if err != nil {
		return err
	}
	for _, f := range existing {
		if err := fwpmFilterDeleteById0(engine, f.id); err != nil {
			return err
		}
	}
	slKey := AshgateSubLayerGUID
	if err := fwpmSubLayerDeleteByKey0(engine, &slKey); err != nil {
		return err
	}
	provKey := AshgateProviderGUID
	if err := fwpmProviderDeleteByKey0(engine, &provKey); err != nil {
		return err
	}

	if err := fwpmTransactionCommit0(engine); err != nil {
		return err
	}
	committed = true
	return nil
}

func (*wfpBackend) CleanLegacy() error {
	return cleanLegacyFirewallRules()
}

// WFPFilterKind classifies an Ashgate WFP filter by its role in Ashgate's
// sublayer arbitration hierarchy.
type WFPFilterKind string

const (
	WFPFilterEmergencyHardBlock WFPFilterKind = "emergency_hard_block" // persistent max-weight hard block (normal / emergency / transfer)
	WFPFilterStandbyHardBlock   WFPFilterKind = "standby_hard_block"   // persistent standby hard block (max-2)
	WFPFilterDynamicSoftPermit  WFPFilterKind = "dynamic_soft_permit"  // non-persistent soft permit (max-1, no CLEAR_ACTION_RIGHT)
	WFPFilterUnknown            WFPFilterKind = "unknown"              // unexpected / malformed / mismatched filter
)

// WFPFilterInfo describes one covered (filter, program) entry in Ashgate's WFP
// state for diagnostics and E2E verification.
type WFPFilterInfo struct {
	FilterID           uint64
	Layer              string
	Program            string
	Provider           string
	Kind               WFPFilterKind
	Action             string
	Weight             uint64
	EffectiveWeight    uint64
	Persistent         bool
	Dynamic            bool
	ClearActionRight   bool
	LoopbackExcluded   bool
	HardBlock          bool
	EmergencyHardBlock bool
	StandbyHardBlock   bool
	DynamicSoftPermit  bool
	EffectiveBlocked   bool
	appID              []byte
}

// WFPState is a read-only snapshot of Ashgate's WFP providers, sublayer, and
// filters in the local Base Filtering Engine. Every Ashgate and transfer filter
// (emergency hard blocks, standby hard blocks, dynamic soft permits, and any
// stray/malformed filters) is reported honestly without hiding rules.
type WFPState struct {
	HasProvider         bool
	HasTransferProvider bool
	HasSubLayer         bool
	SubLayerWeight      uint16
	SubLayerPersistent  bool
	Filters             []WFPFilterInfo
}

// HasEffectiveBlocks reports whether at least one filter entry currently
// provides effective hard-block protection in Ashgate's sublayer.
func (s WFPState) HasEffectiveBlocks() bool {
	for _, f := range s.Filters {
		if f.EffectiveBlocked {
			return true
		}
	}
	return false
}

// HasDynamicPermits reports whether any dynamic soft-permit (or other permit)
// filter is present in the snapshot.
func (s WFPState) HasDynamicPermits() bool {
	for _, f := range s.Filters {
		if f.DynamicSoftPermit || f.Action == "permit" {
			return true
		}
	}
	return false
}

// HasStandbyBlocks reports whether any standby persistent hard-block filter is
// present in the snapshot.
func (s WFPState) HasStandbyBlocks() bool {
	for _, f := range s.Filters {
		if f.StandbyHardBlock {
			return true
		}
	}
	return false
}

// HasEmergencyBlocks reports whether any max-weight emergency/normal/transfer
// persistent hard-block filter is present in the snapshot.
func (s WFPState) HasEmergencyBlocks() bool {
	for _, f := range s.Filters {
		if f.EmergencyHardBlock {
			return true
		}
	}
	return false
}

// EffectivelyBlocked reports whether program is currently effectively
// hard-blocked across all four ALE layers in Ashgate's sublayer.
func (s WFPState) EffectivelyBlocked(program string) bool {
	layers := map[string]bool{}
	for _, f := range s.Filters {
		if MatchesAppPath(f, program) && f.EffectiveBlocked {
			layers[f.Layer] = true
		}
	}
	return len(layers) == len(wfpBlockLayers)
}

// ArmedFor reports whether program is pre-armed for live capture across all
// four ALE layers: covered by valid standby persistent hard blocks AND valid
// dynamic soft permits, with no effective block shadowing it.
func (s WFPState) ArmedFor(program string) bool {
	if !s.HasProvider || !s.HasSubLayer || !s.SubLayerPersistent || s.SubLayerWeight == 0 {
		return false
	}
	standby := map[string]bool{}
	permit := map[string]bool{}
	for _, f := range s.Filters {
		if !MatchesAppPath(f, program) {
			continue
		}
		if f.EffectiveBlocked {
			return false
		}
		if f.StandbyHardBlock {
			standby[f.Layer] = true
		}
		if f.DynamicSoftPermit {
			permit[f.Layer] = true
		}
	}
	return len(standby) == len(wfpBlockLayers) && len(permit) == len(wfpBlockLayers)
}

func filterKind(e wfpFilterEntry) WFPFilterKind {
	switch {
	case e.matchesSpec():
		return WFPFilterEmergencyHardBlock
	case e.matchesStandbySpec():
		return WFPFilterStandbyHardBlock
	case e.matchesDynamicPermitSpec():
		return WFPFilterDynamicSoftPermit
	default:
		return WFPFilterUnknown
	}
}

func filterProviderName(g windows.GUID) string {
	switch g {
	case transferProvider:
		return "transfer"
	case AshgateProviderGUID, (windows.GUID{}):
		return "ashgate"
	default:
		return g.String()
	}
}

func filterActionName(action uint32) string {
	switch action {
	case fwpActionBlock:
		return "block"
	case fwpActionPermit:
		return "permit"
	default:
		return fmt.Sprintf("0x%08x", action)
	}
}

// expandWFPFilterInfo turns one enumerated WFP filter into one WFPFilterInfo
// per covered ALE_APP_ID condition (or one entry with HardBlock=false when the
// filter carries no ALE_APP_ID condition, so stray filters remain visible).
func expandWFPFilterInfo(e wfpFilterEntry) []WFPFilterInfo {
	effW, _ := e.effectiveWeight()
	base := WFPFilterInfo{
		FilterID:           e.id,
		Layer:              layerName(e.layerKey),
		Provider:           filterProviderName(e.providerKey),
		Kind:               filterKind(e),
		Action:             filterActionName(e.action),
		Weight:             e.weightVal,
		EffectiveWeight:    effW,
		Persistent:         (e.flags & fwpmFilterFlagPersistent) != 0,
		Dynamic:            e.isDynamic(),
		ClearActionRight:   (e.flags & fwpmFilterFlagClearActionRight) != 0,
		LoopbackExcluded:   e.hasLoopback,
		HardBlock:          e.matchesHardBlockSpec(),
		EmergencyHardBlock: e.matchesSpec(),
		StandbyHardBlock:   e.matchesStandbySpec(),
		DynamicSoftPermit:  e.matchesDynamicPermitSpec(),
	}
	if len(e.appIDs) == 0 {
		base.Program = e.description
		base.HardBlock = false
		base.EmergencyHardBlock = false
		base.StandbyHardBlock = false
		base.DynamicSoftPermit = false
		base.Kind = WFPFilterUnknown
		return []WFPFilterInfo{base}
	}
	if len(e.appIDs) == 1 {
		prog := e.description
		if len(e.programs) == 1 && e.programs[0] != "" {
			prog = e.programs[0]
		}
		if prog == "" {
			prog = decodeAppIDUTF16(e.appIDs[0])
		}
		base.Program = prog
		base.appID = e.appIDs[0]
		return []WFPFilterInfo{base}
	}
	sortedIDs := make([][]byte, len(e.appIDs))
	copy(sortedIDs, e.appIDs)
	slices.SortFunc(sortedIDs, bytes.Compare)
	havePaths := len(e.programs) == len(sortedIDs)
	out := make([]WFPFilterInfo, 0, len(sortedIDs))
	for i, id := range sortedIDs {
		item := base
		if havePaths {
			item.Program = e.programs[i]
		}
		if item.Program == "" {
			item.Program = decodeAppIDUTF16(id)
		}
		item.appID = id
		out = append(out, item)
	}
	return out
}

// evaluateWFPState constructs a WFPState snapshot from raw metadata and
// enumerated filters, computing EffectiveBlocked per (layer, appID) according
// to WFP intra-sublayer weight arbitration in AshgateSubLayerGUID.
func evaluateWFPState(hasProv, hasTransferProv, hasSL, slPersistent bool, slWeight uint16, entries []wfpFilterEntry) WFPState {
	st := WFPState{
		HasProvider:         hasProv,
		HasTransferProvider: hasTransferProv,
		HasSubLayer:         hasSL,
		SubLayerWeight:      slWeight,
		SubLayerPersistent:  slPersistent,
		Filters:             make([]WFPFilterInfo, 0, len(entries)),
	}
	for _, e := range entries {
		st.Filters = append(st.Filters, expandWFPFilterInfo(e)...)
	}

	slValid := hasSL && slPersistent && slWeight != 0
	if !slValid {
		return st
	}

	// Precompute highest valid hard-block weight and highest non-block override
	// weight per (layer, appID) across all active (non-disabled) filters in
	// AshgateSubLayerGUID. Wildcard filters (no ALE_APP_ID) apply to all apps
	// on that layer.
	type layerAppKey struct {
		layer string
		appID string
	}
	maxBlock := make(map[layerAppKey]uint64)
	hasBlock := make(map[layerAppKey]bool)
	maxOverride := make(map[layerAppKey]uint64)
	hasOverride := make(map[layerAppKey]bool)
	layerWildcardOverride := make(map[string]uint64)
	hasLayerWildcardOverride := make(map[string]bool)

	for _, e := range entries {
		if e.subLayerKey != AshgateSubLayerGUID || (e.flags&fwpmFilterFlagDisabled) != 0 {
			continue
		}
		layer := layerName(e.layerKey)
		w, ok := e.effectiveWeight()
		if e.matchesHardBlockSpec() {
			for _, id := range e.appIDs {
				k := layerAppKey{layer: layer, appID: string(id)}
				if !hasBlock[k] || w > maxBlock[k] {
					hasBlock[k] = true
					maxBlock[k] = w
				}
			}
			continue
		}
		// Any non-hard-block filter (permit, malformed, etc.): treat missing
		// explicit weight pessimistically as max so we never overstate security.
		ow := w
		if !ok {
			ow = wfpMaxFilterWeight
		}
		if len(e.appIDs) == 0 {
			if !hasLayerWildcardOverride[layer] || ow > layerWildcardOverride[layer] {
				hasLayerWildcardOverride[layer] = true
				layerWildcardOverride[layer] = ow
			}
			continue
		}
		for _, id := range e.appIDs {
			k := layerAppKey{layer: layer, appID: string(id)}
			if !hasOverride[k] || ow > maxOverride[k] {
				hasOverride[k] = true
				maxOverride[k] = ow
			}
		}
	}

	for i := range st.Filters {
		f := &st.Filters[i]
		if !f.HardBlock || len(f.appID) == 0 {
			continue
		}
		k := layerAppKey{layer: f.Layer, appID: string(f.appID)}
		if !hasBlock[k] {
			continue
		}
		bw := maxBlock[k]
		if hasOverride[k] && maxOverride[k] >= bw {
			continue
		}
		if hasLayerWildcardOverride[f.Layer] && layerWildcardOverride[f.Layer] >= bw {
			continue
		}
		f.EffectiveBlocked = true
	}
	return st
}

// InspectWFP reads the current Ashgate (and transfer) WFP state without
// modifying anything.
func InspectWFP() (WFPState, error) {
	engine, err := fwpmEngineOpen0()
	if err != nil {
		return WFPState{}, err
	}
	defer fwpmEngineClose0(engine)

	provKey := AshgateProviderGUID
	hasProv, err := fwpmProviderGetByKey0(engine, &provKey)
	if err != nil {
		return WFPState{}, err
	}
	xferKey := transferProvider
	hasXfer, err := fwpmProviderGetByKey0(engine, &xferKey)
	if err != nil {
		return WFPState{}, err
	}
	slKey := AshgateSubLayerGUID
	hasSL, slPersistent, slWeight, err := fwpmSubLayerGetSpec0(engine, &slKey)
	if err != nil {
		return WFPState{}, err
	}
	entries, err := enumAshgateFilters(engine)
	if err != nil {
		return WFPState{}, err
	}
	if hasXfer {
		xferEntries, err := enumProviderFilters(engine, transferProvider)
		if err != nil {
			return WFPState{}, err
		}
		entries = append(entries, xferEntries...)
	}
	return evaluateWFPState(hasProv, hasXfer, hasSL, slPersistent, slWeight, entries), nil
}

// MatchesAppPath reports whether a WFP filter targets program (comparing its
// ALE_APP_ID against the resolved AppID of program, or falling back to its
// description when resolution is unavailable).
func MatchesAppPath(info WFPFilterInfo, program string) bool {
	norm := normalizePath(program)
	if norm == "" {
		return false
	}
	if len(info.appID) > 0 {
		if wantID, err := appIDFromPath(norm); err == nil {
			return bytes.Equal(info.appID, wantID)
		}
	}
	return info.Program != "" && strings.EqualFold(normalizePath(info.Program), norm)
}

func layerName(g windows.GUID) string {
	switch g {
	case fwpmLayerALEAuthConnectV4:
		return "ALE_AUTH_CONNECT_V4"
	case fwpmLayerALEAuthConnectV6:
		return "ALE_AUTH_CONNECT_V6"
	case fwpmLayerALEAuthRecvAcceptV4:
		return "ALE_AUTH_RECV_ACCEPT_V4"
	case fwpmLayerALEAuthRecvAcceptV6:
		return "ALE_AUTH_RECV_ACCEPT_V6"
	default:
		return g.String()
	}
}
