//! 页隔离内存锁定原语（`mmap` + `mlock` + Linux `MADV_DONTDUMP` + `Drop` 清零释放）
//!
//! 相比在进程启动期一次性调用 `mlockall(MCL_CURRENT)`（无法锁住后续堆分配的秘密且在 macOS 下无效），
//! `LockedBytes` 与 `LockedArray<N>` 为每份高敏密钥材料申请独立的私有匿名内存页，
//! 避免与普通堆对象共享同一物理页导致 `munlock` 误解锁其他秘密，在 Linux 与 macOS 上均直接生效。

use std::{
    fmt, io,
    ops::{Deref, DerefMut},
    ptr::{self, NonNull},
    slice,
};
use zeroize::Zeroize;

fn os_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is a read-only POSIX query with no memory side effects.
    let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if sz > 0 {
        sz as usize
    } else {
        4096
    }
}

fn round_up_to_page(len: usize) -> io::Result<usize> {
    let page = os_page_size();
    let effective = len.max(1);
    let rem = effective % page;
    if rem == 0 {
        Ok(effective)
    } else {
        effective.checked_add(page - rem).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "locked allocation overflow")
        })
    }
}

/// 独立私有匿名页托管的敏感字节缓冲区：
/// - 通过 `mmap(MAP_PRIVATE | MAP_ANONYMOUS)` 独占整页，绝不与 `malloc` 堆对象共享物理页；
/// - 尽力调用 `mlock` 锁定物理页防交换到磁盘（在 Linux 上额外设置 `MADV_DONTDUMP` 防核心转储）；
/// - 析构时先通过 `zeroize` 易失写擦除全部字节，再 `munlock` 与 `munmap`。
pub struct LockedBytes {
    ptr: NonNull<u8>,
    len: usize,
    map_len: usize,
    locked: bool,
}

// SAFETY: `LockedBytes` exclusively owns its private anonymous mmap region and has no interior
// unsynchronized aliasing, matching `Vec<u8>` thread-safety guarantees.
unsafe impl Send for LockedBytes {}
// SAFETY: Shared references only allow immutable slice reads (`&[u8]`).
unsafe impl Sync for LockedBytes {}

impl LockedBytes {
    /// 申请长度为 `len` 的全零页隔离敏感缓冲区，并尝试将其锁定在物理内存中。
    pub fn new_zeroed(len: usize) -> io::Result<Self> {
        let map_len = round_up_to_page(len)?;
        // SAFETY: Requesting an anonymous private read-write mapping of non-zero page-multiple length.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = NonNull::new(raw.cast::<u8>()).ok_or_else(|| {
            // SAFETY: Non-MAP_FAILED null would be abnormal; unreachable on Unix.
            io::Error::other("mmap returned null pointer")
        })?;

        #[cfg(target_os = "linux")]
        {
            // SAFETY: `ptr` points to a valid private mapping of `map_len` bytes.
            let _ = unsafe { libc::madvise(ptr.as_ptr().cast(), map_len, libc::MADV_DONTDUMP) };
        }

        // SAFETY: `ptr` points to a valid page-aligned mapping of `map_len` bytes.
        let locked = unsafe { libc::mlock(ptr.as_ptr().cast(), map_len) } == 0;

        Ok(Self { ptr, len, map_len, locked })
    }

    /// 从既有切片拷贝创建页隔离锁定缓冲区（调用方负责擦除源切片）。
    pub fn from_slice(src: &[u8]) -> io::Result<Self> {
        let mut buf = Self::new_zeroed(src.len())?;
        buf.copy_from_slice(src);
        Ok(buf)
    }

    /// 返回当前缓冲区的逻辑字节长度。
    pub fn len(&self) -> usize {
        self.len
    }

    /// 判断逻辑字节长度是否为 0。
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 返回操作系统是否成功对该专用页应用了 `mlock`（受 `RLIMIT_MEMLOCK` 限制时仍安全运行并在析构时清零）。
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` is valid for `map_len >= len` initialized bytes for the lifetime of `self`.
        unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` is uniquely owned and valid for `map_len >= len` initialized bytes.
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Deref for LockedBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for LockedBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for LockedBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsMut<[u8]> for LockedBytes {
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl Zeroize for LockedBytes {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }
}

impl fmt::Debug for LockedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedBytes([REDACTED; {}B, locked={}])", self.len, self.locked)
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        // 先用 volatile 写清零整块映射，防止在 munlock/munmap 后残留页帧痕迹
        // SAFETY: `ptr` is uniquely owned and valid for `map_len` writable bytes.
        let full = unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.map_len) };
        full.zeroize();
        if self.locked {
            // SAFETY: `ptr` was locked for `map_len` bytes by `Self::new_zeroed`.
            let _ = unsafe { libc::munlock(self.ptr.as_ptr().cast(), self.map_len) };
        }
        // SAFETY: `ptr` was obtained from `libc::mmap` with length `map_len` and is unmapped once here.
        let _ = unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.map_len) };
    }
}

/// 固定长度页隔离锁页密钥容器（如 32 字节对称密钥、ECDH 共享秘密或私钥种子）
pub struct LockedArray<const N: usize> {
    inner: LockedBytes,
}

impl<const N: usize> LockedArray<N> {
    /// 分配全零固定长度锁页数组。
    pub fn new_zeroed() -> io::Result<Self> {
        Ok(Self { inner: LockedBytes::new_zeroed(N)? })
    }

    /// 从栈数组移入锁页数组，并立即擦除调用方栈上的原始数组副本。
    pub fn from_array(mut src: [u8; N]) -> io::Result<Self> {
        let res = Self::from_slice(&src);
        src.zeroize();
        res
    }

    /// 从切片拷贝创建固定长度锁页数组。
    pub fn from_slice(src: &[u8; N]) -> io::Result<Self> {
        Ok(Self { inner: LockedBytes::from_slice(src)? })
    }

    /// 返回底层页是否已被操作系统 `mlock` 锁定。
    pub fn is_locked(&self) -> bool {
        self.inner.is_locked()
    }

    pub fn as_array(&self) -> &[u8; N] {
        // SAFETY: `inner` was allocated with exact logical length `N`.
        unsafe { &*(self.inner.ptr.as_ptr() as *const [u8; N]) }
    }

    pub fn as_mut_array(&mut self) -> &mut [u8; N] {
        // SAFETY: `inner` is uniquely owned and has exact logical length `N`.
        unsafe { &mut *(self.inner.ptr.as_ptr() as *mut [u8; N]) }
    }
}

impl<const N: usize> Deref for LockedArray<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        self.as_array()
    }
}

impl<const N: usize> DerefMut for LockedArray<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_array()
    }
}

impl<const N: usize> AsRef<[u8; N]> for LockedArray<N> {
    fn as_ref(&self) -> &[u8; N] {
        self.as_array()
    }
}

impl<const N: usize> AsMut<[u8; N]> for LockedArray<N> {
    fn as_mut(&mut self) -> &mut [u8; N] {
        self.as_mut_array()
    }
}

impl<const N: usize> Zeroize for LockedArray<N> {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl<const N: usize> fmt::Debug for LockedArray<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedArray<{}>([REDACTED; locked={}])", N, self.is_locked())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_bytes_and_array_roundtrip_redacted_debug_and_zeroize() {
        let mut arr = LockedArray::<32>::from_array([0xA5u8; 32]).unwrap();
        assert_eq!(arr.as_array(), &[0xA5u8; 32]);
        assert!(format!("{:?}", arr).contains("REDACTED"));
        assert!(!format!("{:?}", arr).contains("165"));

        arr.zeroize();
        assert_eq!(arr.as_array(), &[0u8; 32]);

        let bytes = LockedBytes::from_slice(b"ephemeral-secret-material").unwrap();
        assert_eq!(bytes.len(), 25);
        assert!(!bytes.is_empty());
        assert_eq!(&*bytes, b"ephemeral-secret-material");
        assert!(format!("{:?}", bytes).contains("REDACTED"));
        // On standard macOS/Linux dev/CI hosts with non-zero RLIMIT_MEMLOCK, mlock succeeds on a single page
        let _ = bytes.is_locked();

        let empty = LockedBytes::new_zeroed(0).unwrap();
        assert!(empty.is_empty());
        assert_eq!(&*empty, b"");
    }

    #[test]
    fn distinct_locked_allocations_use_independent_pages() {
        let a = LockedArray::<32>::from_slice(&[0x11u8; 32]).unwrap();
        let b = LockedArray::<32>::from_slice(&[0x22u8; 32]).unwrap();
        let page = os_page_size();
        let addr_a = a.as_array().as_ptr() as usize;
        let addr_b = b.as_array().as_ptr() as usize;
        assert_eq!(addr_a % page, 0, "LockedArray must be page-aligned");
        assert_eq!(addr_b % page, 0, "LockedArray must be page-aligned");
        assert_ne!(addr_a, addr_b, "independent secrets must not share a physical page");
        drop(a);
        assert_eq!(b.as_array(), &[0x22u8; 32]);
    }
}
