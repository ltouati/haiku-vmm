// SPDX-License-Identifier: MIT
//! Runtime `dlopen` wrapper around `libvirglrenderer.so` for VirtIO-GPU 3D (VirGL).
//!
//! Loading `libvirglrenderer.so` dynamically keeps `vmm` and CI builds free of a hard
//! link-time dependency on `virglrenderer` while automatically enabling full OpenGL /
//! Gallium 3D acceleration whenever `libvirglrenderer.so` is present on the RenkuOS host.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

pub const VIRGL_RENDERER_USE_EGL: c_int = 1 << 0;
pub const VIRGL_RENDERER_USE_SURFACELESS: c_int = 1 << 3;
pub const VIRGL_RENDERER_USE_GLES: c_int = 1 << 4;

pub const VIRGL_CAPSET_VIRGL: u32 = 1;
pub const VIRGL_CAPSET_VIRGL2: u32 = 2;

pub const PIPE_TEXTURE_2D: u32 = 2;
pub const VIRGL_RES_BIND_SAMPLER_VIEW: u32 = 1 << 3;
pub const VIRGL_RES_BIND_SCANOUT: u32 = 1 << 18;

// Gallium/VirGL pixel formats matching VirtIO-GPU 2D formats
pub const VIRGL_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRGL_FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const VIRGL_FORMAT_R8G8B8A8_UNORM: u32 = 67;
pub const VIRGL_FORMAT_R8G8B8X8_UNORM: u32 = 68;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VirglResourceCreateArgs {
    pub handle: u32,
    pub target: u32,
    pub format: u32,
    pub bind: u32,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub array_size: u32,
    pub last_level: u32,
    pub nr_samples: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VirglBox {
    pub x: u32,
    pub y: u32,
    pub z: u32,
    pub w: u32,
    pub h: u32,
    pub d: u32,
}

#[repr(C)]
struct VirglRendererCallbacks {
    version: c_int,
    write_fence: Option<unsafe extern "C" fn(*mut c_void, u32)>,
    create_gl_context: Option<unsafe extern "C" fn(*mut c_void, c_int, *mut c_void) -> *mut c_void>,
    destroy_gl_context: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    make_current: Option<unsafe extern "C" fn(*mut c_void, c_int, *mut c_void) -> c_int>,
    get_drm_fd: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    write_context_fence: Option<unsafe extern "C" fn(*mut c_void, u32, u32, u64)>,
    get_server_fd: Option<unsafe extern "C" fn(*mut c_void, u32) -> c_int>,
    get_egl_display: Option<unsafe extern "C" fn(*mut c_void) -> *mut c_void>,
}

/// Abstract 3D VirGL backend (implemented by `DynVirglBackend` via `dlopen` and mocked in tests).
pub trait VirglBackend: Send {
    fn get_capset_info(&mut self, capset_id: u32) -> (u32, u32);
    fn fill_caps(&mut self, capset_id: u32, version: u32, out: &mut [u8]);
    fn resource_create(&mut self, args: VirglResourceCreateArgs) -> Result<(), i32>;
    fn resource_unref(&mut self, res_id: u32);
    fn resource_attach_iov(&mut self, res_id: u32, iovs: &[libc::iovec]) -> Result<(), i32>;
    fn resource_detach_iov(&mut self, res_id: u32);
    fn context_create(&mut self, ctx_id: u32, name: &[u8]) -> Result<(), i32>;
    fn context_destroy(&mut self, ctx_id: u32);
    fn ctx_attach_resource(&mut self, ctx_id: u32, res_id: u32);
    fn ctx_detach_resource(&mut self, ctx_id: u32, res_id: u32);
    #[allow(clippy::too_many_arguments)]
    fn transfer_write_iov(
        &mut self,
        res_id: u32,
        ctx_id: u32,
        level: u32,
        stride: u32,
        layer_stride: u32,
        bx: VirglBox,
        offset: u64,
    ) -> Result<(), i32>;
    #[allow(clippy::too_many_arguments)]
    fn transfer_read_iov(
        &mut self,
        res_id: u32,
        ctx_id: u32,
        level: u32,
        stride: u32,
        layer_stride: u32,
        bx: VirglBox,
        offset: u64,
    ) -> Result<(), i32>;
    fn submit_cmd(&mut self, ctx_id: u32, cmd: &mut [u32]) -> Result<(), i32>;
    fn create_fence(&mut self, fence_id: u32, ctx_id: u32) -> Result<(), i32>;
    fn poll(&mut self);
}

type FnInit = unsafe extern "C" fn(*mut c_void, c_int, *mut VirglRendererCallbacks) -> c_int;
type FnCleanup = unsafe extern "C" fn(*mut c_void);
type FnPoll = unsafe extern "C" fn();
type FnGetCapSet = unsafe extern "C" fn(u32, *mut u32, *mut u32);
type FnFillCaps = unsafe extern "C" fn(u32, u32, *mut c_void);
type FnResourceCreate =
    unsafe extern "C" fn(*mut VirglResourceCreateArgs, *mut libc::iovec, u32) -> c_int;
type FnResourceUnref = unsafe extern "C" fn(u32);
type FnResourceAttachIov = unsafe extern "C" fn(c_int, *mut libc::iovec, c_int) -> c_int;
type FnResourceDetachIov = unsafe extern "C" fn(c_int, *mut *mut libc::iovec, *mut c_int);
type FnContextCreate = unsafe extern "C" fn(u32, u32, *const c_char) -> c_int;
type FnContextDestroy = unsafe extern "C" fn(u32);
type FnCtxAttachResource = unsafe extern "C" fn(c_int, c_int);
type FnCtxDetachResource = unsafe extern "C" fn(c_int, c_int);
type FnTransferWriteIov = unsafe extern "C" fn(
    u32,
    u32,
    c_int,
    u32,
    u32,
    *mut VirglBox,
    u64,
    *mut libc::iovec,
    u32,
) -> c_int;
type FnTransferReadIov = unsafe extern "C" fn(
    u32,
    u32,
    u32,
    u32,
    u32,
    *mut VirglBox,
    u64,
    *mut libc::iovec,
    c_int,
) -> c_int;
type FnSubmitCmd = unsafe extern "C" fn(*mut c_void, c_int, c_int) -> c_int;
type FnCreateFence = unsafe extern "C" fn(c_int, u32) -> c_int;

struct VirglFns {
    init: FnInit,
    cleanup: Option<FnCleanup>,
    poll: FnPoll,
    get_cap_set: FnGetCapSet,
    fill_caps: FnFillCaps,
    resource_create: FnResourceCreate,
    resource_unref: FnResourceUnref,
    resource_attach_iov: FnResourceAttachIov,
    resource_detach_iov: FnResourceDetachIov,
    context_create: FnContextCreate,
    context_destroy: FnContextDestroy,
    ctx_attach_resource: FnCtxAttachResource,
    ctx_detach_resource: FnCtxDetachResource,
    transfer_write_iov: FnTransferWriteIov,
    transfer_read_iov: FnTransferReadIov,
    submit_cmd: FnSubmitCmd,
    create_fence: FnCreateFence,
}

#[repr(C)]
struct VirglRendererGlCtxParam {
    version: c_int,
    shared: bool,
    major_ver: c_int,
    minor_ver: c_int,
    compat_ctx: c_int,
}

const EGL_DEFAULT_DISPLAY: *mut c_void = ptr::null_mut();
const EGL_NO_DISPLAY: *mut c_void = ptr::null_mut();
const EGL_NO_CONTEXT: *mut c_void = ptr::null_mut();
const EGL_NO_SURFACE: *mut c_void = ptr::null_mut();
const EGL_PLATFORM_SURFACELESS_MESA: u32 = 0x31DD;
const EGL_NONE: i32 = 0x3038;
const EGL_WIDTH: i32 = 0x3057;
const EGL_HEIGHT: i32 = 0x3056;
const EGL_SURFACE_TYPE: i32 = 0x3033;
const EGL_PBUFFER_BIT: i32 = 0x0001;
const EGL_RENDERABLE_TYPE: i32 = 0x3040;
const EGL_OPENGL_ES2_BIT: i32 = 0x0004;
const EGL_OPENGL_BIT: i32 = 0x0008;
const EGL_OPENGL_ES_API: u32 = 0x30A0;
const EGL_OPENGL_API: u32 = 0x30A2;
const EGL_CONTEXT_MAJOR_VERSION: i32 = 0x3098;
const EGL_CONTEXT_MINOR_VERSION: i32 = 0x30FB;
const EGL_CONTEXT_OPENGL_PROFILE_MASK: i32 = 0x30FD;
const EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT: i32 = 0x0000_0001;
const EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT: i32 = 0x0000_0002;

type FnEglGetDisplay = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type FnEglGetPlatformDisplay = unsafe extern "C" fn(u32, *mut c_void, *const isize) -> *mut c_void;
type FnEglInitialize = unsafe extern "C" fn(*mut c_void, *mut i32, *mut i32) -> u32;
type FnEglTerminate = unsafe extern "C" fn(*mut c_void) -> u32;
type FnEglBindApi = unsafe extern "C" fn(u32) -> u32;
type FnEglChooseConfig =
    unsafe extern "C" fn(*mut c_void, *const i32, *mut *mut c_void, i32, *mut i32) -> u32;
type FnEglCreateContext =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *const i32) -> *mut c_void;
type FnEglDestroyContext = unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32;
type FnEglCreatePbufferSurface =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const i32) -> *mut c_void;
type FnEglDestroySurface = unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32;
type FnEglMakeCurrent =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> u32;

struct EglWinsys {
    egl_handle: *mut c_void,
    display: *mut c_void,
    config: *mut c_void,
    pbuffer: *mut c_void,
    root_ctx: *mut c_void,
    is_gles: bool,
    bind_api: FnEglBindApi,
    create_context: FnEglCreateContext,
    destroy_context: FnEglDestroyContext,
    destroy_surface: FnEglDestroySurface,
    make_current: FnEglMakeCurrent,
    terminate: FnEglTerminate,
}

impl EglWinsys {
    fn try_init() -> Result<Box<Self>, String> {
        let candidates = [
            "libEGL.so.1",
            "libEGL.so",
            "/boot/system/lib/libEGL.so.1",
            "/boot/system/lib/libEGL.so",
        ];
        let mut egl_handle: *mut c_void = ptr::null_mut();
        for path in candidates {
            if let Ok(cpath) = CString::new(path) {
                let h = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
                if !h.is_null() {
                    egl_handle = h;
                    break;
                }
            }
        }
        if egl_handle.is_null() {
            return Err("libEGL.so.1 not found".into());
        }

        unsafe fn load<T>(h: *mut c_void, name: &CStr) -> Result<T, String> {
            let p = unsafe { libc::dlsym(h, name.as_ptr()) };
            if p.is_null() {
                return Err(format!("missing EGL symbol {}", name.to_string_lossy()));
            }
            Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
        }

        let (
            get_display,
            get_platform_display,
            initialize,
            terminate,
            bind_api,
            choose_config,
            create_context,
            destroy_context,
            create_pbuffer,
            destroy_surface,
            make_current,
        ) = match (|| -> Result<_, String> {
            unsafe {
                let get_display: FnEglGetDisplay = load(egl_handle, c"eglGetDisplay")?;
                let get_platform_display: Option<FnEglGetPlatformDisplay> =
                    load(egl_handle, c"eglGetPlatformDisplay").ok();
                let initialize: FnEglInitialize = load(egl_handle, c"eglInitialize")?;
                let terminate: FnEglTerminate = load(egl_handle, c"eglTerminate")?;
                let bind_api: FnEglBindApi = load(egl_handle, c"eglBindAPI")?;
                let choose_config: FnEglChooseConfig = load(egl_handle, c"eglChooseConfig")?;
                let create_context: FnEglCreateContext = load(egl_handle, c"eglCreateContext")?;
                let destroy_context: FnEglDestroyContext = load(egl_handle, c"eglDestroyContext")?;
                let create_pbuffer: FnEglCreatePbufferSurface =
                    load(egl_handle, c"eglCreatePbufferSurface")?;
                let destroy_surface: FnEglDestroySurface = load(egl_handle, c"eglDestroySurface")?;
                let make_current: FnEglMakeCurrent = load(egl_handle, c"eglMakeCurrent")?;
                Ok((
                    get_display,
                    get_platform_display,
                    initialize,
                    terminate,
                    bind_api,
                    choose_config,
                    create_context,
                    destroy_context,
                    create_pbuffer,
                    destroy_surface,
                    make_current,
                ))
            }
        })() {
            Ok(syms) => syms,
            Err(e) => {
                unsafe { libc::dlclose(egl_handle) };
                return Err(e);
            }
        };

        let mut major = 0i32;
        let mut minor = 0i32;
        let mut display = EGL_NO_DISPLAY;
        if let Some(gpd) = get_platform_display {
            let d = unsafe { gpd(EGL_PLATFORM_SURFACELESS_MESA, EGL_DEFAULT_DISPLAY, ptr::null()) };
            if d != EGL_NO_DISPLAY && unsafe { initialize(d, &mut major, &mut minor) } != 0 {
                display = d;
            }
        }
        if display == EGL_NO_DISPLAY {
            let d = unsafe { get_display(EGL_DEFAULT_DISPLAY) };
            if d != EGL_NO_DISPLAY && unsafe { initialize(d, &mut major, &mut minor) } != 0 {
                display = d;
            }
        }
        if display == EGL_NO_DISPLAY {
            unsafe { libc::dlclose(egl_handle) };
            return Err("eglInitialize failed on both surfaceless and default EGL displays".into());
        }

        let mut config: *mut c_void = ptr::null_mut();
        let mut num_cfg = 0i32;
        let mut is_gles = false;
        let gl_attrs = [
            EGL_SURFACE_TYPE,
            EGL_PBUFFER_BIT,
            EGL_RENDERABLE_TYPE,
            EGL_OPENGL_BIT,
            EGL_NONE,
        ];
        if unsafe { choose_config(display, gl_attrs.as_ptr(), &mut config, 1, &mut num_cfg) } == 0
            || num_cfg < 1
        {
            let gles_attrs = [
                EGL_SURFACE_TYPE,
                EGL_PBUFFER_BIT,
                EGL_RENDERABLE_TYPE,
                EGL_OPENGL_ES2_BIT,
                EGL_NONE,
            ];
            if unsafe { choose_config(display, gles_attrs.as_ptr(), &mut config, 1, &mut num_cfg) }
                == 0
                || num_cfg < 1
            {
                unsafe {
                    terminate(display);
                    libc::dlclose(egl_handle);
                }
                return Err("eglChooseConfig failed for both GL and GLES2".into());
            }
            is_gles = true;
        }

        let pb_attrs = [EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE];
        let pbuffer = unsafe { create_pbuffer(display, config, pb_attrs.as_ptr()) };

        log::info!(
            "VirtIO-GPU 3D: EGL {major}.{minor} initialized (gles={is_gles}, pbuffer={})",
            !pbuffer.is_null()
        );

        Ok(Box::new(Self {
            egl_handle,
            display,
            config,
            pbuffer,
            root_ctx: EGL_NO_CONTEXT,
            is_gles,
            bind_api,
            create_context,
            destroy_context,
            destroy_surface,
            make_current,
            terminate,
        }))
    }
}

impl Drop for EglWinsys {
    fn drop(&mut self) {
        if self.display != EGL_NO_DISPLAY {
            unsafe {
                (self.make_current)(self.display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
                if self.pbuffer != EGL_NO_SURFACE {
                    (self.destroy_surface)(self.display, self.pbuffer);
                }
                (self.terminate)(self.display);
            }
            self.pbuffer = EGL_NO_SURFACE;
            self.display = EGL_NO_DISPLAY;
        }
        if !self.egl_handle.is_null() {
            unsafe { libc::dlclose(self.egl_handle) };
            self.egl_handle = ptr::null_mut();
        }
    }
}

const OSMESA_RGBA: u32 = 0x1908;
const OSMESA_FORMAT: i32 = 0x22;
const OSMESA_DEPTH_BITS: i32 = 0x30;
const OSMESA_STENCIL_BITS: i32 = 0x31;
const OSMESA_PROFILE: i32 = 0x33;
const OSMESA_CORE_PROFILE: i32 = 0x34;
const OSMESA_COMPAT_PROFILE: i32 = 0x35;
const OSMESA_CONTEXT_MAJOR_VERSION: i32 = 0x36;
const OSMESA_CONTEXT_MINOR_VERSION: i32 = 0x37;
const GL_UNSIGNED_BYTE: u32 = 0x1401;

type FnOsMesaCreateContextAttribs =
    unsafe extern "C" fn(*const i32, *mut c_void) -> *mut c_void;
type FnOsMesaCreateContextExt =
    unsafe extern "C" fn(u32, i32, i32, i32, *mut c_void) -> *mut c_void;
type FnOsMesaDestroyContext = unsafe extern "C" fn(*mut c_void);
type FnOsMesaMakeCurrent =
    unsafe extern "C" fn(*mut c_void, *mut c_void, u32, i32, i32) -> u8;

struct OsMesaWinsys {
    handle: *mut c_void,
    root_ctx: *mut c_void,
    dummy_fb: Vec<u8>,
    create_attribs: Option<FnOsMesaCreateContextAttribs>,
    create_ext: FnOsMesaCreateContextExt,
    destroy_ctx: FnOsMesaDestroyContext,
    make_current: FnOsMesaMakeCurrent,
}

impl OsMesaWinsys {
    fn try_init() -> Result<Self, String> {
        let candidates = [
            "libOSMesa.so.8",
            "libOSMesa.so",
            "/boot/system/lib/libOSMesa.so.8",
            "/boot/system/lib/libOSMesa.so",
        ];
        let mut handle: *mut c_void = ptr::null_mut();
        for path in candidates {
            if let Ok(cpath) = CString::new(path) {
                let h = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
                if !h.is_null() {
                    handle = h;
                    break;
                }
            }
        }
        if handle.is_null() {
            return Err("libOSMesa.so.8 not found".into());
        }

        unsafe fn load<T>(h: *mut c_void, name: &CStr) -> Result<T, String> {
            let p = unsafe { libc::dlsym(h, name.as_ptr()) };
            if p.is_null() {
                return Err(format!("missing OSMesa symbol {}", name.to_string_lossy()));
            }
            Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
        }

        let (create_attribs, create_ext, destroy_ctx, make_current) = match (|| -> Result<_, String> {
            unsafe {
                let create_attribs: Option<FnOsMesaCreateContextAttribs> =
                    load(handle, c"OSMesaCreateContextAttribs").ok();
                let create_ext: FnOsMesaCreateContextExt = load(handle, c"OSMesaCreateContextExt")?;
                let destroy_ctx: FnOsMesaDestroyContext = load(handle, c"OSMesaDestroyContext")?;
                let make_current: FnOsMesaMakeCurrent = load(handle, c"OSMesaMakeCurrent")?;
                Ok((create_attribs, create_ext, destroy_ctx, make_current))
            }
        })() {
            Ok(syms) => syms,
            Err(e) => {
                unsafe { libc::dlclose(handle) };
                return Err(e);
            }
        };

        log::info!("VirtIO-GPU 3D: OSMesa OpenGL 4.5 winsys initialized (EGL fallback)");
        Ok(Self {
            handle,
            root_ctx: ptr::null_mut(),
            dummy_fb: vec![0u8; 16 * 16 * 4],
            create_attribs,
            create_ext,
            destroy_ctx,
            make_current,
        })
    }
}

impl Drop for OsMesaWinsys {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { libc::dlclose(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

enum GlWinsysInner {
    Egl(EglWinsys),
    OsMesa(OsMesaWinsys),
}

struct GlWinsys {
    inner: GlWinsysInner,
    last_fence: AtomicU64,
}

impl GlWinsys {
    fn try_init() -> Result<Box<Self>, String> {
        match EglWinsys::try_init() {
            Ok(egl) => Ok(Box::new(Self {
                inner: GlWinsysInner::Egl(*egl),
                last_fence: AtomicU64::new(0),
            })),
            Err(egl_err) => match OsMesaWinsys::try_init() {
                Ok(osmesa) => Ok(Box::new(Self {
                    inner: GlWinsysInner::OsMesa(osmesa),
                    last_fence: AtomicU64::new(0),
                })),
                Err(osmesa_err) => Err(format!("EGL: {egl_err}; OSMesa: {osmesa_err}")),
            },
        }
    }

    fn is_gles(&self) -> bool {
        matches!(&self.inner, GlWinsysInner::Egl(e) if e.is_gles)
    }
}

unsafe extern "C" fn virgl_write_fence_cb(cookie: *mut c_void, fence: u32) {
    if !cookie.is_null() {
        let ws = unsafe { &*(cookie as *const GlWinsys) };
        ws.last_fence.store(u64::from(fence), Ordering::Release);
    }
}

unsafe extern "C" fn virgl_create_gl_ctx_cb(
    cookie: *mut c_void,
    _scanout_idx: c_int,
    param: *mut c_void,
) -> *mut c_void {
    if cookie.is_null() || param.is_null() {
        return EGL_NO_CONTEXT;
    }
    let ws = unsafe { &mut *(cookie as *mut GlWinsys) };
    let p = unsafe { &*(param as *const VirglRendererGlCtxParam) };
    match &mut ws.inner {
        GlWinsysInner::Egl(egl) => {
            let api = if egl.is_gles {
                EGL_OPENGL_ES_API
            } else {
                EGL_OPENGL_API
            };
            unsafe { (egl.bind_api)(api) };
            let share = if p.shared {
                egl.root_ctx
            } else {
                EGL_NO_CONTEXT
            };
            let mut attrs = Vec::with_capacity(8);
            if p.major_ver > 0 {
                attrs.push(EGL_CONTEXT_MAJOR_VERSION);
                attrs.push(p.major_ver);
                attrs.push(EGL_CONTEXT_MINOR_VERSION);
                attrs.push(p.minor_ver);
            }
            if !egl.is_gles && p.major_ver >= 3 {
                attrs.push(EGL_CONTEXT_OPENGL_PROFILE_MASK);
                attrs.push(if p.compat_ctx != 0 {
                    EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT
                } else {
                    EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT
                });
            }
            attrs.push(EGL_NONE);
            let mut ctx =
                unsafe { (egl.create_context)(egl.display, egl.config, share, attrs.as_ptr()) };
            if ctx == EGL_NO_CONTEXT {
                let fallback = [EGL_NONE];
                ctx = unsafe {
                    (egl.create_context)(egl.display, egl.config, share, fallback.as_ptr())
                };
            }
            if ctx != EGL_NO_CONTEXT && egl.root_ctx == EGL_NO_CONTEXT {
                egl.root_ctx = ctx;
            }
            ctx
        }
        GlWinsysInner::OsMesa(om) => {
            let share = if p.shared {
                om.root_ctx
            } else {
                ptr::null_mut()
            };
            let mut ctx = if let Some(create_attribs) = om.create_attribs {
                let mut attrs = vec![
                    OSMESA_FORMAT,
                    OSMESA_RGBA as i32,
                    OSMESA_DEPTH_BITS,
                    24,
                    OSMESA_STENCIL_BITS,
                    8,
                ];
                if p.major_ver > 0 {
                    attrs.push(OSMESA_CONTEXT_MAJOR_VERSION);
                    attrs.push(p.major_ver);
                    attrs.push(OSMESA_CONTEXT_MINOR_VERSION);
                    attrs.push(p.minor_ver);
                }
                if p.major_ver >= 3 {
                    attrs.push(OSMESA_PROFILE);
                    attrs.push(if p.compat_ctx != 0 {
                        OSMESA_COMPAT_PROFILE
                    } else {
                        OSMESA_CORE_PROFILE
                    });
                }
                attrs.push(0);
                unsafe { create_attribs(attrs.as_ptr(), share) }
            } else {
                ptr::null_mut()
            };
            if ctx.is_null() {
                ctx = unsafe { (om.create_ext)(OSMESA_RGBA, 24, 8, 0, share) };
            }
            if !ctx.is_null() && om.root_ctx.is_null() {
                om.root_ctx = ctx;
            }
            ctx
        }
    }
}

unsafe extern "C" fn virgl_destroy_gl_ctx_cb(cookie: *mut c_void, ctx: *mut c_void) {
    if cookie.is_null() || ctx.is_null() {
        return;
    }
    let ws = unsafe { &mut *(cookie as *mut GlWinsys) };
    match &mut ws.inner {
        GlWinsysInner::Egl(egl) => {
            if egl.root_ctx == ctx {
                egl.root_ctx = EGL_NO_CONTEXT;
            }
            unsafe { (egl.destroy_context)(egl.display, ctx) };
        }
        GlWinsysInner::OsMesa(om) => {
            if om.root_ctx == ctx {
                om.root_ctx = ptr::null_mut();
            }
            unsafe { (om.destroy_ctx)(ctx) };
        }
    }
}

unsafe extern "C" fn virgl_make_current_cb(
    cookie: *mut c_void,
    _scanout_idx: c_int,
    ctx: *mut c_void,
) -> c_int {
    if cookie.is_null() {
        return -1;
    }
    let ws = unsafe { &mut *(cookie as *mut GlWinsys) };
    match &mut ws.inner {
        GlWinsysInner::Egl(egl) => {
            let surf = if ctx == EGL_NO_CONTEXT {
                EGL_NO_SURFACE
            } else {
                egl.pbuffer
            };
            let ok = unsafe { (egl.make_current)(egl.display, surf, surf, ctx) };
            if ok != 0 {
                0
            } else {
                let ok2 =
                    unsafe { (egl.make_current)(egl.display, EGL_NO_SURFACE, EGL_NO_SURFACE, ctx) };
                if ok2 != 0 { 0 } else { -1 }
            }
        }
        GlWinsysInner::OsMesa(om) => {
            if ctx.is_null() {
                return 0;
            }
            let ok = unsafe {
                (om.make_current)(
                    ctx,
                    om.dummy_fb.as_mut_ptr() as *mut c_void,
                    GL_UNSIGNED_BYTE,
                    16,
                    16,
                )
            };
            if ok != 0 { 0 } else { -1 }
        }
    }
}

unsafe extern "C" fn virgl_get_egl_display_cb(cookie: *mut c_void) -> *mut c_void {
    if cookie.is_null() {
        return EGL_NO_DISPLAY;
    }
    let ws = unsafe { &*(cookie as *const GlWinsys) };
    match &ws.inner {
        GlWinsysInner::Egl(egl) => egl.display,
        GlWinsysInner::OsMesa(_) => EGL_NO_DISPLAY,
    }
}

/// Dynamically loaded `libvirglrenderer.so` backend backed by EGL (preferred) or OSMesa.
/// Must be created and used on the same dedicated GPU worker thread (GL thread affinity).
pub struct DynVirglBackend {
    handle: *mut c_void,
    fns: VirglFns,
    _callbacks: Box<VirglRendererCallbacks>,
    _winsys: Box<GlWinsys>,
    /// Keep attached iovec arrays alive until detach/unref since virglrenderer stores the pointer.
    attached_iovs: std::collections::HashMap<u32, Box<[libc::iovec]>>,
}

// SAFETY: Created inside the dedicated GPU worker thread and never shared across threads.
unsafe impl Send for DynVirglBackend {}

impl DynVirglBackend {
    /// Attempt to load `libvirglrenderer.so` and initialize headless surfaceless EGL VirGL.
    pub fn try_load_and_init() -> Result<Self, String> {
        let candidates = [
            "libvirglrenderer.so.1",
            "libvirglrenderer.so",
            "/boot/system/lib/libvirglrenderer.so.1",
            "/boot/system/lib/libvirglrenderer.so",
            "/boot/system/data/rsl/libvirglrenderer.so",
            "/boot/system/non-packaged/lib/libvirglrenderer.so",
        ];

        let mut handle: *mut c_void = ptr::null_mut();
        for path in candidates {
            if let Ok(cpath) = CString::new(path) {
                let h = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
                if !h.is_null() {
                    handle = h;
                    log::info!("VirtIO-GPU 3D: loaded '{path}'");
                    break;
                }
            }
        }
        if handle.is_null() {
            return Err("libvirglrenderer.so not found".into());
        }

        unsafe fn load_sym<T>(handle: *mut c_void, name: &CStr) -> Result<T, String> {
            let sym = unsafe { libc::dlsym(handle, name.as_ptr()) };
            if sym.is_null() {
                return Err(format!(
                    "missing symbol '{}' in libvirglrenderer",
                    name.to_string_lossy()
                ));
            }
            Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&sym) })
        }

        let fns = unsafe {
            match (|| -> Result<VirglFns, String> {
                Ok(VirglFns {
                    init: load_sym(handle, c"virgl_renderer_init")?,
                    cleanup: load_sym(handle, c"virgl_renderer_cleanup").ok(),
                    poll: load_sym(handle, c"virgl_renderer_poll")?,
                    get_cap_set: load_sym(handle, c"virgl_renderer_get_cap_set")?,
                    fill_caps: load_sym(handle, c"virgl_renderer_fill_caps")?,
                    resource_create: load_sym(handle, c"virgl_renderer_resource_create")?,
                    resource_unref: load_sym(handle, c"virgl_renderer_resource_unref")?,
                    resource_attach_iov: load_sym(handle, c"virgl_renderer_resource_attach_iov")?,
                    resource_detach_iov: load_sym(handle, c"virgl_renderer_resource_detach_iov")?,
                    context_create: load_sym(handle, c"virgl_renderer_context_create")?,
                    context_destroy: load_sym(handle, c"virgl_renderer_context_destroy")?,
                    ctx_attach_resource: load_sym(handle, c"virgl_renderer_ctx_attach_resource")?,
                    ctx_detach_resource: load_sym(handle, c"virgl_renderer_ctx_detach_resource")?,
                    transfer_write_iov: load_sym(handle, c"virgl_renderer_transfer_write_iov")?,
                    transfer_read_iov: load_sym(handle, c"virgl_renderer_transfer_read_iov")?,
                    submit_cmd: load_sym(handle, c"virgl_renderer_submit_cmd")?,
                    create_fence: load_sym(handle, c"virgl_renderer_create_fence")?,
                })
            })() {
                Ok(f) => f,
                Err(e) => {
                    libc::dlclose(handle);
                    return Err(e);
                }
            }
        };

        let mut winsys = match GlWinsys::try_init() {
            Ok(w) => w,
            Err(e) => {
                unsafe { libc::dlclose(handle) };
                return Err(e);
            }
        };

        let has_egl = matches!(winsys.inner, GlWinsysInner::Egl(_));
        let mut callbacks = Box::new(VirglRendererCallbacks {
            version: if has_egl { 4 } else { 1 },
            write_fence: Some(virgl_write_fence_cb),
            create_gl_context: Some(virgl_create_gl_ctx_cb),
            destroy_gl_context: Some(virgl_destroy_gl_ctx_cb),
            make_current: Some(virgl_make_current_cb),
            get_drm_fd: None,
            write_context_fence: None,
            get_server_fd: None,
            get_egl_display: if has_egl {
                Some(virgl_get_egl_display_cb)
            } else {
                None
            },
        });

        let cookie = (&mut *winsys as *mut GlWinsys) as *mut c_void;
        let init_flags = if winsys.is_gles() {
            VIRGL_RENDERER_USE_GLES
        } else {
            0
        };
        let rc = unsafe { (fns.init)(cookie, init_flags, &mut *callbacks) };
        if rc != 0 {
            unsafe { libc::dlclose(handle) };
            return Err(format!("virgl_renderer_init failed with error {rc}"));
        }

        log::info!("VirtIO-GPU 3D: virglrenderer initialized via caller GL winsys");
        Ok(Self {
            handle,
            fns,
            _callbacks: callbacks,
            _winsys: winsys,
            attached_iovs: std::collections::HashMap::new(),
        })
    }
}

impl Drop for DynVirglBackend {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            if let Some(cleanup) = self.fns.cleanup {
                let cookie = (&mut *self._winsys as *mut GlWinsys) as *mut c_void;
                unsafe { cleanup(cookie) };
            }
            self.attached_iovs.clear();
            unsafe { libc::dlclose(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

impl VirglBackend for DynVirglBackend {
    fn get_capset_info(&mut self, capset_id: u32) -> (u32, u32) {
        let mut max_ver = 0u32;
        let mut max_size = 0u32;
        unsafe { (self.fns.get_cap_set)(capset_id, &mut max_ver, &mut max_size) };
        (max_ver, max_size)
    }

    fn fill_caps(&mut self, capset_id: u32, version: u32, out: &mut [u8]) {
        unsafe { (self.fns.fill_caps)(capset_id, version, out.as_mut_ptr() as *mut c_void) };
    }

    fn resource_create(&mut self, mut args: VirglResourceCreateArgs) -> Result<(), i32> {
        let rc = unsafe { (self.fns.resource_create)(&mut args, ptr::null_mut(), 0) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn resource_unref(&mut self, res_id: u32) {
        unsafe { (self.fns.resource_unref)(res_id) };
        self.attached_iovs.remove(&res_id);
    }

    fn resource_attach_iov(&mut self, res_id: u32, iovs: &[libc::iovec]) -> Result<(), i32> {
        let mut boxed: Box<[libc::iovec]> = iovs.to_vec().into_boxed_slice();
        let rc = unsafe {
            (self.fns.resource_attach_iov)(
                res_id as c_int,
                boxed.as_mut_ptr(),
                boxed.len() as c_int,
            )
        };
        if rc == 0 {
            self.attached_iovs.insert(res_id, boxed);
            Ok(())
        } else {
            Err(rc)
        }
    }

    fn resource_detach_iov(&mut self, res_id: u32) {
        let mut old_iov: *mut libc::iovec = ptr::null_mut();
        let mut old_num: c_int = 0;
        unsafe {
            (self.fns.resource_detach_iov)(res_id as c_int, &mut old_iov, &mut old_num);
        }
        self.attached_iovs.remove(&res_id);
    }

    fn context_create(&mut self, ctx_id: u32, name: &[u8]) -> Result<(), i32> {
        let rc = unsafe {
            (self.fns.context_create)(ctx_id, name.len() as u32, name.as_ptr() as *const c_char)
        };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn context_destroy(&mut self, ctx_id: u32) {
        unsafe { (self.fns.context_destroy)(ctx_id) };
    }

    fn ctx_attach_resource(&mut self, ctx_id: u32, res_id: u32) {
        unsafe { (self.fns.ctx_attach_resource)(ctx_id as c_int, res_id as c_int) };
    }

    fn ctx_detach_resource(&mut self, ctx_id: u32, res_id: u32) {
        unsafe { (self.fns.ctx_detach_resource)(ctx_id as c_int, res_id as c_int) };
    }

    fn transfer_write_iov(
        &mut self,
        res_id: u32,
        ctx_id: u32,
        level: u32,
        stride: u32,
        layer_stride: u32,
        mut bx: VirglBox,
        offset: u64,
    ) -> Result<(), i32> {
        let rc = unsafe {
            (self.fns.transfer_write_iov)(
                res_id,
                ctx_id,
                level as c_int,
                stride,
                layer_stride,
                &mut bx,
                offset,
                ptr::null_mut(),
                0,
            )
        };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn transfer_read_iov(
        &mut self,
        res_id: u32,
        ctx_id: u32,
        level: u32,
        stride: u32,
        layer_stride: u32,
        mut bx: VirglBox,
        offset: u64,
    ) -> Result<(), i32> {
        let rc = unsafe {
            (self.fns.transfer_read_iov)(
                res_id,
                ctx_id,
                level,
                stride,
                layer_stride,
                &mut bx,
                offset,
                ptr::null_mut(),
                0,
            )
        };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn submit_cmd(&mut self, ctx_id: u32, cmd: &mut [u32]) -> Result<(), i32> {
        let rc = unsafe {
            (self.fns.submit_cmd)(
                cmd.as_mut_ptr() as *mut c_void,
                ctx_id as c_int,
                cmd.len() as c_int,
            )
        };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn create_fence(&mut self, fence_id: u32, ctx_id: u32) -> Result<(), i32> {
        let rc = unsafe { (self.fns.create_fence)(fence_id as c_int, ctx_id) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn poll(&mut self) {
        unsafe { (self.fns.poll)() };
    }
}
