#include "pak_engine.h"
#include "anti_tamper.h"
#include "crypto.h"
#include "obf_str.h"
#include "raw_syscall.h"
#include "vault_factors_gen.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <zlib.h>

namespace shield {

static inline uint16_t rd16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

static inline uint32_t rd32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

static inline uint64_t rd64(const uint8_t* p) {
    return static_cast<uint64_t>(rd32(p)) | (static_cast<uint64_t>(rd32(p + 4)) << 32);
}

static bool zlib_decompress(const uint8_t* in, size_t in_len, uint32_t expected_len, std::vector<uint8_t>& out) {
    out.resize(expected_len);
    if (expected_len == 0) return true;
    uLongf dest_len = static_cast<uLongf>(expected_len);
    int zret = ::uncompress(out.data(), &dest_len, in, static_cast<uLong>(in_len));
    if (zret != Z_OK || dest_len != expected_len) {
        out.clear();
        return false;
    }
    return true;
}

static void replace_all(std::string& s, const std::string& from, const std::string& to) {
    if (from.empty()) return;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
}

PakEngine& PakEngine::instance() {
    static PakEngine inst;
    return inst;
}

PakEngine::~PakEngine() {
    if (apk_fd_ >= 0) {
        sys::close_fd(apk_fd_);
        apk_fd_ = -1;
    }
    secure_zero(k_pak_, sizeof(k_pak_));
    secure_zero(k_vault_, sizeof(k_vault_));
}

std::string PakEngine::random_hex(size_t nbytes) const {
    std::vector<uint8_t> rnd(nbytes, 0);
    int fd = sys::open_ro(OBF("/dev/urandom").c_str());
    if (fd >= 0) {
        size_t got = 0;
        while (got < nbytes) {
            ssize_t n = sys::read_fd(fd, rnd.data() + got, nbytes - got);
            if (n <= 0) break;
            got += static_cast<size_t>(n);
        }
        sys::close_fd(fd);
    }
    static const char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(nbytes * 2);
    for (uint8_t b : rnd) {
        out.push_back(HEX[(b >> 4) & 0x0Fu]);
        out.push_back(HEX[b & 0x0Fu]);
    }
    return out;
}

bool PakEngine::init() {
    std::lock_guard<std::mutex> lk(mu_);
    if (ready_) return true;
    ApkInfo info;
    if (!inspect_self_apk(info)) return false;
    return init_internal(info, false);
}

bool PakEngine::init_with_apk_path(const std::string& apk_path, const std::string& pkg_name, bool skip_tamper_check) {
    std::lock_guard<std::mutex> lk(mu_);
    if (apk_fd_ >= 0) {
        sys::close_fd(apk_fd_);
        apk_fd_ = -1;
    }
    ready_ = false;
    entries_.clear();
    vault_cache_.clear();
    ApkInfo info;
    if (!inspect_apk_at_path(apk_path, pkg_name, info)) return false;
    return init_internal(info, skip_tamper_check);
}

bool PakEngine::init_internal(const ApkInfo& info, bool skip_tamper_check) {
    apk_fd_ = info.fd;
    pak_base_ = info.pak_offset;
    pak_size_ = info.pak_size;

    if (pak_size_ < 56) return false;

    // 1. Reconstruct split factors & derive K_pak / K_vault via HKDF-SHA256
    uint8_t f1[16], f2[16], f3[16], f4[16];
    factors::get_f1(f1);
    factors::get_f2(f2);
    factors::get_f3(f3);
    factors::get_f4(f4);

    uint8_t tamper = skip_tamper_check ? 0u : probe_tamper_mask();

    uint8_t ikm[64];
    std::memcpy(ikm, info.cert_sha256, 32);
    std::memcpy(ikm + 32, f1, 16);
    std::memcpy(ikm + 48, f2, 16);
    // Implicit key poisoning if debugger/Frida detected (no explicit exit branch)
    ikm[0] ^= tamper;
    ikm[31] ^= static_cast<uint8_t>(tamper << 1);

    std::vector<uint8_t> salt_in;
    salt_in.insert(salt_in.end(), info.pkg_name.begin(), info.pkg_name.end());
    salt_in.insert(salt_in.end(), f3, f3 + 16);
    uint8_t salt[32];
    Sha256::hash(salt_in.data(), salt_in.size(), salt);

    std::string pfx_pak = OBF("LPAK2:pak:");
    std::vector<uint8_t> info_pak;
    info_pak.insert(info_pak.end(), pfx_pak.begin(), pfx_pak.end());
    info_pak.insert(info_pak.end(), info.pkg_name.begin(), info.pkg_name.end());
    info_pak.insert(info_pak.end(), f4, f4 + 16);

    std::string pfx_vlt = OBF("LPAK2:vlt:");
    std::vector<uint8_t> info_vlt;
    info_vlt.insert(info_vlt.end(), pfx_vlt.begin(), pfx_vlt.end());
    info_vlt.insert(info_vlt.end(), info.pkg_name.begin(), info.pkg_name.end());
    info_vlt.insert(info_vlt.end(), f4, f4 + 16);

    hkdf_sha256(salt, 32, ikm, 64, info_pak.data(), info_pak.size(), k_pak_, 32);
    hkdf_sha256(salt, 32, ikm, 64, info_vlt.data(), info_vlt.size(), k_vault_, 32);

    secure_zero(f1, 16); secure_zero(f2, 16);
    secure_zero(f3, 16); secure_zero(f4, 16);
    secure_zero(ikm, 64); secure_zero(salt, 32);

    // 2. Read & verify 56-byte core.pak header
    uint8_t hdr[56];
    if (!sys::pread_exact(apk_fd_, hdr, 56, static_cast<int64_t>(pak_base_))) {
        return false;
    }
    std::string magic = OBF("LPAK");
    if (std::memcmp(hdr, magic.data(), 4) != 0) return false;
    uint32_t ver = rd32(hdr + 4);
    uint32_t count = rd32(hdr + 8);
    uint64_t toc_off = rd64(hdr + 12);
    uint32_t toc_plain_len = rd32(hdr + 20);
    uint32_t toc_cipher_len = rd32(hdr + 24);
    const uint8_t* toc_nonce = hdr + 28;
    const uint8_t* toc_tag = hdr + 40;

    if (ver != 2 || count == 0 || count > 20000) return false;
    if (toc_off < 56 || toc_off + toc_cipher_len > pak_size_) return false;

    // 3. Decrypt & inflate TOC with K_pak (fails automatically if APK re-signed!)
    std::vector<uint8_t> toc_ct(toc_cipher_len);
    if (!sys::pread_exact(apk_fd_, toc_ct.data(), toc_cipher_len, static_cast<int64_t>(pak_base_ + toc_off))) {
        return false;
    }
    std::vector<uint8_t> toc_z(toc_cipher_len);
    if (!aes256_gcm_decrypt(k_pak_, toc_nonce, hdr, 40, toc_ct.data(), toc_cipher_len, toc_tag, toc_z.data())) {
        secure_zero(k_pak_, 32);
        secure_zero(k_vault_, 32);
        return false;
    }
    std::vector<uint8_t> toc_plain;
    if (!zlib_decompress(toc_z.data(), toc_z.size(), toc_plain_len, toc_plain)) {
        return false;
    }

    // 4. Parse TOC records
    size_t pos = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (pos + 3 > toc_plain.size()) return false;
        PakEntry e;
        e.kind = toc_plain[pos];
        uint16_t path_len = rd16(toc_plain.data() + pos + 1);
        pos += 3;
        if (pos + path_len + 44 > toc_plain.size()) return false;
        e.path.assign(reinterpret_cast<const char*>(toc_plain.data() + pos), path_len);
        pos += path_len;
        e.data_offset = rd64(toc_plain.data() + pos);
        e.cipher_len = rd32(toc_plain.data() + pos + 8);
        e.plain_len = rd32(toc_plain.data() + pos + 12);
        std::memcpy(e.nonce, toc_plain.data() + pos + 16, 12);
        std::memcpy(e.tag, toc_plain.data() + pos + 28, 16);
        pos += 44;

        if (e.data_offset < 56 || e.data_offset + e.cipher_len > pak_size_) return false;
        entries_[e.path] = e;
    }

    // 5. Generate per-launch random bootToken + one-shot Core JS slugs
    boot_token_ = random_hex(16);
    const std::string pfx = OBF("__s/");
    const std::string ext = OBF(".js");
    slots_[0] = {pfx + random_hex(12) + ext, OBF("loader.js"), false};
    slots_[1] = {pfx + random_hex(12) + ext, OBF("picker.js"), false};
    slots_[2] = {pfx + random_hex(12) + ext, OBF("js/bundle.js"), false};
    slots_[3] = {pfx + random_hex(12) + ext, OBF("game.js"), false};

    ready_ = true;
    return true;
}

bool PakEngine::decrypt_entry(const PakEntry& e, std::vector<uint8_t>& out_plain) const {
    std::vector<uint8_t> ct(e.cipher_len);
    if (!sys::pread_exact(apk_fd_, ct.data(), e.cipher_len, static_cast<int64_t>(pak_base_ + e.data_offset))) {
        return false;
    }
    // AAD = kind(1) || plain_len_le(4) || path_utf8
    std::vector<uint8_t> aad;
    aad.reserve(5 + e.path.size());
    aad.push_back(e.kind);
    aad.push_back(static_cast<uint8_t>(e.plain_len & 0xFFu));
    aad.push_back(static_cast<uint8_t>((e.plain_len >> 8) & 0xFFu));
    aad.push_back(static_cast<uint8_t>((e.plain_len >> 16) & 0xFFu));
    aad.push_back(static_cast<uint8_t>((e.plain_len >> 24) & 0xFFu));
    aad.insert(aad.end(), e.path.begin(), e.path.end());

    const uint8_t* key = (e.kind == 2) ? k_vault_ : k_pak_;
    std::vector<uint8_t> zbuf(e.cipher_len);
    if (!aes256_gcm_decrypt(key, e.nonce, aad.data(), aad.size(), ct.data(), ct.size(), e.tag, zbuf.data())) {
        return false;
    }
    return zlib_decompress(zbuf.data(), zbuf.size(), e.plain_len, out_plain);
}

std::string PakEngine::build_index_html(const std::string& tmpl) const {
    // Build self-deleting closure-sealed native bridge bootstrap.
    // Clears own-property mocks on XHR reuse (open/abort) so LayaAir pooled Loader
    // instances always read native ArrayBuffer responses for .sk / .ani assets.
    std::string boot =
        "<script>(function(){"
        "var _t='" + boot_token_ + "';"
        "var _b=window._nB;"
        "var _tc={};"
        "function _call(o,a){return _b?_b.x(_t,o,a||''):'';}"
        "var _nv={"
        "t:function(k){if(!_tc[k]){var r=_call(1,k);_tc[k]=r?JSON.parse(r):{};}return _tc[k];},"
        "c:function(m,a,b){var r=_call(2,m+','+a+','+b);var v=Number(r);return isNaN(v)?0:v;},"
        "dice:function(ks){var r=_call(3,ks||'');return r?JSON.parse(r):{};},"
        "cfg:function(p){return _call(4,p||'');}"
        "};"
        "Object.defineProperty(window,'__NV',{value:Object.freeze(_nv),writable:false,configurable:false});"
        "var _vp=['gameLevData.json','trollLevData.json'];"
        "function _hit(u){if(!u)return '';var s=String(u).split('?')[0];for(var i=0;i<_vp.length;i++){if(s.indexOf(_vp[i])!==-1)return _vp[i];}return '';}"
        "var _of=window.fetch;"
        "if(_of){window.fetch=function(u,o){var k=_hit(typeof u==='string'?u:(u&&u.url));if(k){var txt=_nv.cfg(k);return txt?Promise.resolve(new Response(txt,{status:200,headers:{'Content-Type':'application/json; charset=utf-8'}})):Promise.reject(new Error('HTTP 404'));}return _of.apply(this,arguments).then(function(r){if(!r.ok)return Promise.reject(new Error('HTTP '+r.status));return r;});};}"
        "var _X=window.XMLHttpRequest;"
        "if(_X){var _op=_X.prototype.open,_sd=_X.prototype.send,_ab=_X.prototype.abort;"
        "function _clr(x){if(x.__vp){delete x.readyState;delete x.status;delete x.statusText;delete x.responseText;delete x.response;delete x.responseURL;x.__vp=0;}}"
        "_X.prototype.open=function(m,u){this.__vg=(this.__vg||0)+1;_clr(this);this.__vk=_hit(u);this.__vu=u?String(u):'';return _op.apply(this,arguments);};"
        "_X.prototype.abort=function(){this.__vg=(this.__vg||0)+1;_clr(this);this.__vk='';return _ab.apply(this,arguments);};"
        "_X.prototype.send=function(){"
        "if(this.__vk){var self=this,k=this.__vk,url=this.__vu,gen=(self.__vg=(self.__vg||0)+1);self.__vk='';setTimeout(function(){"
        "if(self.__vg!==gen)return;"
        "var txt=_nv.cfg(k);var ok=!!txt;var resp=txt;"
        "if(self.responseType==='json'){try{resp=JSON.parse(txt);}catch(e){resp=null;}}"
        "else if(self.responseType==='arraybuffer'){resp=new TextEncoder().encode(txt).buffer;}"
        "else if(self.responseType==='blob'){resp=new Blob([txt],{type:'application/json'});}"
        "Object.defineProperty(self,'readyState',{get:function(){return 4;},configurable:true});"
        "Object.defineProperty(self,'status',{get:function(){return ok?200:404;},configurable:true});"
        "Object.defineProperty(self,'statusText',{get:function(){return ok?'OK':'Not Found';},configurable:true});"
        "Object.defineProperty(self,'responseText',{get:function(){return txt;},configurable:true});"
        "Object.defineProperty(self,'response',{get:function(){return resp;},configurable:true});"
        "Object.defineProperty(self,'responseURL',{get:function(){return url;},configurable:true});"
        "self.__vp=1;"
        "try{self.dispatchEvent(new Event('readystatechange'));if(self.__vp&&self.__vg===gen)self.dispatchEvent(new Event('load'));if(self.__vp&&self.__vg===gen)self.dispatchEvent(new Event('loadend'));}"
        "catch(e){if(self.__vp&&self.__vg===gen&&typeof self.onreadystatechange==='function')self.onreadystatechange();if(self.__vp&&self.__vg===gen&&typeof self.onload==='function')self.onload();}"
        "},0);return;}"
        "return _sd.apply(this,arguments);};}"
        "if(document.currentScript)document.currentScript.remove();"
        "})();</script>";

    std::string html = tmpl;
    replace_all(html, "<!--__SHIELD_BOOT__-->", boot);
    replace_all(html, "__ONESHOT_0__", "/" + slots_[0].slug);
    replace_all(html, "__ONESHOT_1__", "/" + slots_[1].slug);
    replace_all(html, "__ONESHOT_2__", "/" + slots_[2].slug);
    replace_all(html, "__ONESHOT_3__", "/" + slots_[3].slug);
    return html;
}

bool PakEngine::fetch_http_asset(const std::string& req_path, std::vector<uint8_t>& out_bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!ready_) return false;

    // Canonicalize path: strip query/hash, collapse // and /./, resolve /../
    std::string raw = req_path;
    size_t q = raw.find_first_of("?#");
    if (q != std::string::npos) raw.resize(q);
    std::vector<std::string> segs;
    size_t i = 0;
    while (i < raw.size()) {
        while (i < raw.size() && raw[i] == '/') ++i;
        size_t st = i;
        while (i < raw.size() && raw[i] != '/') ++i;
        if (i > st) {
            std::string seg = raw.substr(st, i - st);
            if (seg == ".") continue;
            if (seg == "..") {
                if (!segs.empty()) segs.pop_back();
            } else {
                segs.push_back(std::move(seg));
            }
        }
    }
    std::string p;
    for (size_t k = 0; k < segs.size(); ++k) {
        if (k > 0) p.push_back('/');
        p += segs[k];
    }
    if (p.empty()) p = OBF("index.html");

    // 1. Check one-shot core JS routes (second access returns 404!)
    for (int i = 0; i < 4; ++i) {
        if (p == slots_[i].slug) {
            if (slots_[i].consumed) return false;
            slots_[i].consumed = true;
            auto it = entries_.find(slots_[i].real_path);
            if (it == entries_.end() || it->second.kind != 1) return false;
            return decrypt_entry(it->second, out_bytes);
        }
    }

    // 2. Lookup normal HTTP asset (kind == 0 ONLY; kind == 1 one-shot & kind == 2 vault are blocked!)
    auto it = entries_.find(p);
    if (it == entries_.end()) return false;
    if (it->second.kind != 0) return false;

    std::vector<uint8_t> plain;
    if (!decrypt_entry(it->second, plain)) return false;

    if (p == OBF("index.html")) {
        std::string tmpl(reinterpret_cast<const char*>(plain.data()), plain.size());
        std::string rendered = build_index_html(tmpl);
        out_bytes.assign(rendered.begin(), rendered.end());
        return true;
    }

    out_bytes = std::move(plain);
    return true;
}

std::string PakEngine::handle_bridge(const std::string& token, int op, const std::string& arg) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!ready_) return {};
    if (token.size() != boot_token_.size() ||
        !ct_memeq(reinterpret_cast<const uint8_t*>(token.data()),
                  reinterpret_cast<const uint8_t*>(boot_token_.data()),
                  boot_token_.size())) {
        return {};
    }

    // op 1: Core building/economy table from C++ Vault (vault/build_cfg.json)
    if (op == 1) {
        std::string vpath = OBF("vault/") + arg + OBF(".json");
        auto cit = vault_cache_.find(vpath);
        if (cit != vault_cache_.end()) return cit->second;
        auto it = entries_.find(vpath);
        if (it == entries_.end() || it->second.kind != 2) return {};
        std::vector<uint8_t> plain;
        if (!decrypt_entry(it->second, plain)) return {};
        std::string s(reinterpret_cast<const char*>(plain.data()), plain.size());
        vault_cache_[vpath] = s;
        return s;
    }

    // op 2: Core economy & gold settlement math operator (mode,a,b)
    if (op == 2) {
        int mode = 0;
        double a = 0.0, b = 0.0;
        if (std::sscanf(arg.c_str(), "%d,%lf,%lf", &mode, &a, &b) != 3) {
            return "0";
        }
        double res = 0.0;
        if (mode == 1) {
            // Gold balance delta (cad)
            res = a + b;
        } else if (mode == 2) {
            // 1-decimal rounded income accumulation (gold1 / gold1_Count)
            double bi = std::round(b * 10.0) / 10.0;
            res = std::round((a + bi) * 10.0) / 10.0;
        } else {
            return "0";
        }
        char out[64];
        std::snprintf(out, sizeof(out), "%.10g", res);
        return std::string(out);
    }

    // op 3: Self-select magic box dictionary from C++ Vault (vault/dice_names.json)
    if (op == 3) {
        std::string vpath = OBF("vault/dice_names.json");
        auto cit = vault_cache_.find(vpath);
        if (cit != vault_cache_.end()) return cit->second;
        auto it = entries_.find(vpath);
        if (it == entries_.end() || it->second.kind != 2) return {};
        std::vector<uint8_t> plain;
        if (!decrypt_entry(it->second, plain)) return {};
        std::string s(reinterpret_cast<const char*>(plain.data()), plain.size());
        vault_cache_[vpath] = s;
        return s;
    }

    // op 4: Protected level/hunter JSON config from C++ Vault
    if (op == 4) {
        std::string vpath;
        if (arg == OBF("gameLevData.json")) {
            vpath = OBF("vault/gameLevData.json");
        } else if (arg == OBF("trollLevData.json")) {
            vpath = OBF("vault/trollLevData.json");
        } else {
            return {};
        }
        auto cit = vault_cache_.find(vpath);
        if (cit != vault_cache_.end()) return cit->second;
        auto it = entries_.find(vpath);
        if (it == entries_.end() || it->second.kind != 2) return {};
        std::vector<uint8_t> plain;
        if (!decrypt_entry(it->second, plain)) return {};
        std::string s(reinterpret_cast<const char*>(plain.data()), plain.size());
        vault_cache_[vpath] = s;
        return s;
    }

    return {};
}

} // namespace shield
