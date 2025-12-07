import { createDirectus, rest, staticToken, authentication } from '@directus/sdk';
import { INTERNAL_API_TOKEN, DIRECTUS_URL } from '$env/static/private';

export const internalApiClient = createDirectus(DIRECTUS_URL).with(staticToken(INTERNAL_API_TOKEN)).with(rest()); // Client for INTERNAL API USER (used for things that users aren't allowed to do)

// Create a client for app's users. 
// Each call should create a new isolated instance to avoid shared state between requests
export function createUserClient(accessToken) {
    const client = createDirectus(DIRECTUS_URL).with(authentication('json')).with(rest());
    client.setToken(accessToken);
    return client;
}

