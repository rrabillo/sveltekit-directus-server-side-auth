import { ACCESS_TOKEN_NAME, REFRESH_TOKEN_NAME } from "$env/static/private";
import { readMe } from "@directus/sdk";
import AuthService from "$lib/services/AuthService.js";
import { createUserClient } from "$lib/directus.js";

export async function handle({ event, resolve }) {
    event.locals.user = false;
    if (event.cookies.get(ACCESS_TOKEN_NAME) && event.cookies.get(REFRESH_TOKEN_NAME)) {
        const authService = new AuthService(event);
        const isTokenValid = await authService.ensureValidToken();

        if (isTokenValid) {
            const auth = authService.getAuthFromCookies();
            event.locals.auth = auth;
            const userClient = createUserClient(auth.accessToken);
            event.locals.user = await userClient.request(readMe({ fields: ['id', 'username', 'email'] }));
            event.locals.access_token = event.cookies.get(ACCESS_TOKEN_NAME);
        }
    }
    return await resolve(event);
}

