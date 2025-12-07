import { readUsers } from "@directus/sdk";
import { ACCESS_TOKEN_NAME, APP_ENV, DIRECTUS_URL, REFRESH_TOKEN_NAME } from "$env/static/private";
import { error } from "@sveltejs/kit";
import { internalApiClient } from "$lib/directus.js";

export default class AuthService {

    constructor(event) {
        this.event = event;
    }

    async login(email, password) {
        try {

            if (!email) {
                error(400, {
                    message: 'Unknown e-mail',
                });
            }

            const user = await internalApiClient.request(readUsers({
                filter: {
                    email: {
                        _eq: email
                    }
                }
            }));


            if (!user.length) {
                error(400, {
                    message: 'Unknown e-mail',
                });
            }


            const response = await fetch(DIRECTUS_URL + 'auth/login', { // Directus SDK seems buggy, use REST API
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    email,
                    password,
                    mode: 'json'
                })
            });

            if (!response.ok) {
                error(400, {
                    message: 'Invalid user credentials.',
                });
            }

            const result = await response.json();

            this.setAuthCookies(result.data);

        }
        catch (error) {
            throw error;
        }
    }

    async logout() {
        try {
            const refresh_token = this.getAuthFromCookies().refreshToken;
            const response = await fetch(DIRECTUS_URL + 'auth/logout', { // Directus SDK seems buggy. Maybe not need to call the API for a logout, but we never know (security ?)
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    refresh_token: refresh_token,
                    mode: 'json'
                })
            });
        }
        catch (error) {
            throw (error);
        }
        finally {
            this.clearAuthCookies();
        }
    }

    getAuthFromCookies() {
        try {
            const accessTokenCookie = this.event.cookies.get(ACCESS_TOKEN_NAME);
            const refreshToken = this.event.cookies.get(REFRESH_TOKEN_NAME);

            if (!accessTokenCookie || !refreshToken) return null;

            const accessTokenData = JSON.parse(accessTokenCookie);

            return {
                accessToken: accessTokenData.token,
                expiresAt: accessTokenData.expiresAt,
                refreshToken
            };

        }
        catch (error) {
            console.error('❌ Error while parsing cookies:', error);
            this.clearAuthCookies();
            return null;
        }
    }

    async ensureValidToken() {
        const auth = this.getAuthFromCookies();
        if (!auth) return null;
        if (auth.expiresAt <= Date.now()) { // Token is not valid anymore
            try {
                const response = await fetch(DIRECTUS_URL + 'auth/refresh', { // Directus SDK seems buggy for refresh, use REST API
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({
                        refresh_token: auth.refreshToken,
                        mode: 'json'
                    })
                });

                if (!response.ok) {
                    throw new Error('Erreur lors du rafraîchissement du token');
                }

                const jsonResponse = await response.json();
                this.setAuthCookies(jsonResponse.data);

            }
            catch (error) {
                this.clearAuthCookies();
                return false;
            }
        }

        return true;
    }

    clearAuthCookies() {
        const cookieOptions = { httpOnly: true, secure: APP_ENV === 'prod', path: '/', maxAge: 0 };
        this.event.cookies.delete(ACCESS_TOKEN_NAME, cookieOptions);
        this.event.cookies.delete(REFRESH_TOKEN_NAME, cookieOptions);
    }

    setAuthCookies(tokens) {
        const cookieOptions = {
            httpOnly: true,
            secure: APP_ENV === 'prod',
            path: '/',
            sameSite: 'strict',
            maxAge: 6 * 24 * 60 * 60 // 6 days. Directus refresh tokens is valid 7 days. We ensure to get a new one before
        };

        const accessTokenData = {
            token: tokens.access_token,
            expiresAt: Date.now() + tokens.expires // timesamp
        };

        this.event.cookies.set(ACCESS_TOKEN_NAME, JSON.stringify(accessTokenData), cookieOptions);

        this.event.cookies.set(REFRESH_TOKEN_NAME, tokens.refresh_token, cookieOptions);
    }

}

