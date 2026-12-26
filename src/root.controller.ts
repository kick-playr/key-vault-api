import { Controller, Get, Header } from '@nestjs/common';

@Controller()
export class RootController {
  @Get()
  @Header('Cache-Control', 'no-store')
  status() {
    return { service: 'key-vault-api', status: 'ok', docs: '/docs' };
  }
}
