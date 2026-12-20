import { fetchSecurityConfig } from "../../utils/sysConfig.js";
import { verifyPassword, rehashIfNeeded } from "../../utils/auth/passwordHash.js";
import { createSession } from "../../utils/auth/sessionManager.js";
import { getDatabase } from "../../utils/databaseAdapter.js";

/**
 * v14：全站统一登录——只用一套登录账号+密码
 * （BASIC_USER / BASIC_PASS，面板「访问账号」保存值优先）。
 * 登录成功创建 admin 会话，首页、相册、历史、管理端共用。
 * AUTH_CODE 仅作旧版兼容：未设置账号密码时才按旧普通访问密码校验。
 * 账号密码都未设置时不锁死，直接放行并创建会话（设置页会提示尽快设置）。
 */
export async function onRequestPost(context) {
    const { request, env } = context;
    const body = await request.json().catch(() => ({}));
    const username = typeof body.username === 'string' ? body.username.trim() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const authCode = body.authCode;

    let securityConfig;
    try {
        securityConfig = await fetchSecurityConfig(env, { throwOnError: true });
    } catch (error) {
        console.error('Login blocked because security config could not be loaded:', error);
        return new Response(JSON.stringify({ error: 'Security config unavailable' }), {
            status: 503,
            headers: { 'Content-Type': 'application/json' },
        });
    }

    const adminUsername = securityConfig.auth.admin.adminUsername || '';
    const adminPassword = securityConfig.auth.admin.adminPassword || '';
    const loginConfigured = !!adminUsername.trim() && !!adminPassword.trim();

    if (loginConfigured) {
        if (username !== adminUsername.trim()) {
            return new Response(JSON.stringify({ error: 'Unauthorized' }), {
                status: 401,
                headers: { 'Content-Type': 'application/json' },
            });
        }
        const passwordMatch = await verifyPassword(password, adminPassword);
        if (!passwordMatch) {
            return new Response(JSON.stringify({ error: 'Unauthorized' }), {
                status: 401,
                headers: { 'Content-Type': 'application/json' },
            });
        }
        await rehashIfNeeded(getDatabase(env), password, adminPassword, 'auth.admin.adminPassword');
        const { cookie } = await createSession(env, 'admin');
        return new Response(JSON.stringify({ success: true }), {
            status: 200,
            headers: { 'Content-Type': 'application/json', 'Set-Cookie': cookie },
        });
    }

    const rightAuthCode = securityConfig.auth.user.authCode;
    if (rightAuthCode !== undefined && rightAuthCode !== '') {
        const code = authCode !== undefined ? authCode : password;
        const isValid = await verifyPassword(code, rightAuthCode);
        if (!isValid) {
            return new Response(JSON.stringify({ error: 'Unauthorized' }), {
                status: 401,
                headers: { 'Content-Type': 'application/json' },
            });
        }
        await rehashIfNeeded(getDatabase(env), code, rightAuthCode, 'auth.user.authCode');
        const { cookie } = await createSession(env, 'user');
        return new Response(JSON.stringify({ success: true }), {
            status: 200,
            headers: { 'Content-Type': 'application/json', 'Set-Cookie': cookie },
        });
    }

    const { cookie } = await createSession(env, 'admin');
    return new Response(JSON.stringify({ success: true, loginConfigured: false }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'Set-Cookie': cookie },
    });
}
