import React from 'react';
import { screen } from '@testing-library/react';
import App, { queryClient } from 'components/App';
import { render } from 'lib/testHelpers';
import { useGetUserInfo } from 'lib/hooks/api/roles';
import { useAppInfo } from 'lib/hooks/api/appConfig';
import { showServerError } from 'lib/errorHandling';

jest.mock('lib/errorHandling', () => ({
  ...jest.requireActual('lib/errorHandling'),
  showServerError: jest.fn(),
}));

jest.mock('components/Nav/Nav', () => () => <div>Navigation</div>);

jest.mock('components/Version/Version', () => () => <div>Version</div>);

jest.mock('components/NavBar/NavBar', () => () => <div>NavBar</div>);

jest.mock('lib/hooks/api/roles', () => ({
  useGetUserInfo: jest.fn(),
}));
jest.mock('lib/hooks/api/appConfig', () => ({
  useAppInfo: jest.fn(),
}));

describe('App', () => {
  beforeEach(() => {
    (useGetUserInfo as jest.Mock).mockImplementation(() => ({
      data: {},
    }));
    (useAppInfo as jest.Mock).mockImplementation(() => ({
      data: {},
    }));

    render(<App />, {
      initialEntries: ['/'],
    });
  });

  it('Renders navigation', async () => {
    expect(await screen.findByText('Navigation')).toBeInTheDocument();
  });

  it('Renders NavBar', async () => {
    expect(screen.getByText('NavBar')).toBeInTheDocument();
  });
});

describe('App query errors', () => {
  const failQuery = (key: string, meta?: Record<string, unknown>) => {
    const error = new Error(key);
    return queryClient
      .fetchQuery({
        queryKey: [key],
        queryFn: () => Promise.reject(error),
        meta,
      })
      .catch(() => error);
  };

  it('shows the server error of a failed query', async () => {
    const error = await failQuery('regular-query');

    expect(showServerError).toHaveBeenCalledWith(error);
  });

  it('does not show the error of a silent query', async () => {
    const error = await failQuery('silent-query', { silent: true });

    expect(showServerError).not.toHaveBeenCalledWith(error);
  });
});
