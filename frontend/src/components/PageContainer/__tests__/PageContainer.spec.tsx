import React from 'react';
import fetchMock from 'fetch-mock';
import { act, screen, waitFor } from '@testing-library/react';
import { render } from 'lib/testHelpers';
import PageContainer from 'components/PageContainer/PageContainer';
import { useClusters } from 'lib/hooks/api/clusters';
import {
  Action,
  AuthenticationInfo,
  Cluster,
  ControllerType,
  PermissionCheck,
  PermissionMode,
  ResourceType,
  ServerStatus,
} from 'generated-sources';
import { useGetUserInfo } from 'lib/hooks/api/roles';
import { clusterNewConfigPath } from 'lib/paths';
import { resetPermissionBatcher } from 'lib/permissionBatcher';
import {
  evaluationsPath,
  holdPermissionEvaluations,
  mockPermissionEvaluations,
  waitForPermissionDecisions,
} from 'lib/hooks/__tests__/permissionTestUtils';

jest.mock('components/Version/Version', () => () => <div>Version</div>);

interface DataType {
  data: Cluster[] | undefined;
}

jest.mock('lib/hooks/api/clusters');
jest.mock('lib/hooks/api/roles');
const mockedNavigate = jest.fn();
jest.mock('react-router-dom', () => ({
  ...jest.requireActual('react-router-dom'),
  useNavigate: () => mockedNavigate,
}));
describe('Page Container', () => {
  const pageContainer = (
    <PageContainer>
      <div>child</div>
    </PageContainer>
  );

  const renderComponent = (
    hasDynamicConfig: boolean,
    data: DataType,
    {
      authInfo = { rbacEnabled: false },
      path = '/',
    }: { authInfo?: AuthenticationInfo; path?: string } = {}
  ) => {
    const useClustersMock = useClusters as jest.Mock;
    useClustersMock.mockReturnValue(data);
    const useGetUserInfoMock = useGetUserInfo as jest.Mock;
    useGetUserInfoMock.mockReturnValue({
      data: authInfo,
    });
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: jest.fn().mockImplementation(() => ({
        matches: false,
        addListener: jest.fn(),
      })),
    });
    return render(pageContainer, {
      globalSettings: { hasDynamicConfig },
      initialEntries: [path],
    });
  };

  it('render the inner container', async () => {
    renderComponent(false, { data: undefined });
    expect(screen.getByText('child')).toBeInTheDocument();
  });

  describe('Redirect to the Wizard page', () => {
    it('redirects to new cluster configuration page if there are no clusters and dynamic config is enabled', async () => {
      renderComponent(true, { data: [] });

      expect(mockedNavigate).toHaveBeenCalled();
    });

    it('should not navigate to new cluster config page when there are clusters', async () => {
      renderComponent(true, {
        data: [
          {
            name: 'Cluster 1',
            status: ServerStatus.ONLINE,
            controller: ControllerType.KRAFT,
          },
        ],
      });

      expect(mockedNavigate).not.toHaveBeenCalled();
    });

    it('should not navigate to new cluster config page when there are no clusters and hasDynamicConfig is false', async () => {
      renderComponent(false, {
        data: [],
      });

      expect(mockedNavigate).not.toHaveBeenCalled();
    });

    it('should not navigate to new cluster config page when it is open already', async () => {
      renderComponent(true, { data: [] }, { path: clusterNewConfigPath });

      expect(mockedNavigate).not.toHaveBeenCalled();
    });

    describe('in EVALUATE mode', () => {
      // the server lists no permissions in this mode
      const authInfo: AuthenticationInfo = {
        rbacEnabled: true,
        permissionMode: PermissionMode.EVALUATE,
        userInfo: { username: 'admin', permissions: [] },
      };

      // stands in for the PDP: allows viewing the application config
      const allowApplicationConfig = ({ resource, action }: PermissionCheck) =>
        resource === ResourceType.APPLICATIONCONFIG && action === Action.VIEW;

      beforeEach(() => {
        fetchMock.restore();
        resetPermissionBatcher({ windowMs: 1 });
      });

      it('redirects once when the server allows configuring the application after the clusters arrived', async () => {
        const release = holdPermissionEvaluations(allowApplicationConfig);
        const { rerender } = renderComponent(true, { data: [] }, { authInfo });

        await waitFor(() =>
          expect(fetchMock.calls(evaluationsPath)).toHaveLength(1)
        );
        expect(mockedNavigate).not.toHaveBeenCalled();

        await act(async () => release());
        await waitFor(() => expect(mockedNavigate).toHaveBeenCalledTimes(1));
        expect(mockedNavigate).toHaveBeenCalledWith(clusterNewConfigPath);

        // the clusters and the decision arrive anew, without another redirect
        (useClusters as jest.Mock).mockReturnValue({ data: [] });
        rerender(pageContainer);
        await waitForPermissionDecisions();
        expect(mockedNavigate).toHaveBeenCalledTimes(1);
      });

      it('does not redirect when the server denies configuring the application', async () => {
        mockPermissionEvaluations(() => false);
        renderComponent(true, { data: [] }, { authInfo });

        await waitFor(() =>
          expect(fetchMock.calls(evaluationsPath)).toHaveLength(1)
        );
        await waitForPermissionDecisions();

        expect(mockedNavigate).not.toHaveBeenCalled();
      });

      it('does not redirect when the new cluster config page is open already', async () => {
        mockPermissionEvaluations(allowApplicationConfig);
        renderComponent(
          true,
          { data: [] },
          { authInfo, path: clusterNewConfigPath }
        );

        await waitFor(() =>
          expect(fetchMock.calls(evaluationsPath)).toHaveLength(1)
        );
        await waitForPermissionDecisions();

        expect(mockedNavigate).not.toHaveBeenCalled();
      });

      it('does not ask the server without dynamic config', async () => {
        mockPermissionEvaluations(allowApplicationConfig);
        renderComponent(false, { data: [] }, { authInfo });

        await waitForPermissionDecisions();

        expect(fetchMock.calls()).toHaveLength(0);
        expect(mockedNavigate).not.toHaveBeenCalled();
      });
    });
  });
});
