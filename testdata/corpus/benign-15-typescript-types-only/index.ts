export interface Client { request(url: string): Promise<Response>; }
