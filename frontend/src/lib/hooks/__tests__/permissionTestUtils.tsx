import React, { PropsWithChildren } from 'react';
import fetchMock from 'fetch-mock';
import { act, renderHook } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  PermissionCheck,
  PermissionEvaluationRequest,
} from 'generated-sources';
import {
  UserInfoRolesAccessContext,
  UserInfoType,
} from 'components/contexts/UserInfoRolesAccessContext';
import { RolesModifiedTypes } from 'lib/permissions';

export const evaluationsPath = '/api/authorization/evaluations';

// stands in for the PDP: allows resources named "public-*"
export const allowPublic = ({ value }: PermissionCheck) =>
  !!value?.startsWith('public-');

const checksOf = (opts: unknown) =>
  (
    JSON.parse(
      (opts as RequestInit).body as string
    ) as PermissionEvaluationRequest
  ).checks;

/** Answers every POST with one decision per check of its body. */
export const mockPermissionEvaluations = (
  decide: (check: PermissionCheck) => boolean = allowPublic
) =>
  fetchMock.post(evaluationsPath, (_url, opts) => ({
    decisions: checksOf(opts).map(decide),
  }));

/**
 * Like mockPermissionEvaluations, but holds the answers until released, for
 * asserting what is shown while the permissions load. Returns the release,
 * after which every POST is answered at once.
 */
export const holdPermissionEvaluations = (
  decide: (check: PermissionCheck) => boolean = allowPublic
) => {
  let released = false;
  const held: Array<() => void> = [];
  fetchMock.post(evaluationsPath, (_url, opts) => {
    const answer = { decisions: checksOf(opts).map(decide) };
    if (released) return answer;
    return new Promise((resolve) => {
      held.push(() => resolve(answer));
    });
  });
  return () => {
    released = true;
    held.splice(0).forEach((answer) => answer());
  };
};

/** The checks of every POST, in request order. */
export const sentPermissionChecks = () =>
  fetchMock.calls(evaluationsPath).map(([, opts]) => checksOf(opts));

/**
 * Renders the hook with the given user info and a query client of its own,
 * returned for inspecting the permission queries.
 */
export function renderPermissionHook<Result>(
  hook: () => Result,
  userInfo: Partial<UserInfoType> = {}
) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const value: UserInfoType = {
    username: 'test',
    roles: new Map() as RolesModifiedTypes,
    rbacFlag: true,
    ...userInfo,
  };
  const wrapper = ({ children }: PropsWithChildren) => (
    <QueryClientProvider client={queryClient}>
      <UserInfoRolesAccessContext.Provider value={value}>
        {children}
      </UserInfoRolesAccessContext.Provider>
    </QueryClientProvider>
  );
  return { queryClient, ...renderHook(hook, { wrapper }) };
}

/** The permission queries in the cache of the client. */
export const permissionQueries = (queryClient: QueryClient) =>
  queryClient.getQueryCache().findAll({ queryKey: ['permission'] });

/** Waits long enough for a batched POST to be sent (the window is 1ms). */
export const waitForBatchWindow = () =>
  new Promise((resolve) => {
    setTimeout(resolve, 20);
  });

/** Waits until the answers of the POSTs sent so far are rendered. */
export const waitForPermissionDecisions = () =>
  act(async () => {
    await fetchMock.flush(true);
    await waitForBatchWindow();
  });
